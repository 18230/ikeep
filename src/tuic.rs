//! TUIC v5, with certificates and session-bound exporter authentication.
#[path = "tuic_udp.rs"]
pub(crate) mod udp;
use crate::endings::{mark, Stage};
use crate::{
    config::{Config, NetKind, RouteContext, Rule, TuicConfig},
    inbound::{read_target, Target},
    outbound::connect_for,
    trojan::make_quic_tls_config,
};
use quinn::{
    congestion::{BbrConfig, CubicConfig, NewRenoConfig},
    crypto::rustls::QuicServerConfig,
    Connection, Endpoint, ServerConfig, TransportConfig,
};
use std::{io, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroizing;

const VERSION: u8 = 5;
const AUTH: u8 = 0;
const CONNECT: u8 = 1;
const PACKET: u8 = 2;
const DISSOCIATE: u8 = 3;
const HEARTBEAT: u8 = 4;

fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn net_error<T: std::fmt::Display>(e: T) -> io::Error {
    io::Error::other(e.to_string())
}
struct Credentials {
    keys: crate::users::List<Credential>,
    idle: u64,
    full_cone: bool,
}
struct Credential {
    uuid: Zeroizing<[u8; 16]>,
    password: Zeroizing<String>,
}
pub struct Server {
    tag: String,
    pub quic: ServerConfig,
    credential: Arc<Credentials>,
    zero_rtt: bool,
}
impl Server {
    pub fn new(
        users: &mut crate::users::Builder<'_>,
        conf: &TuicConfig,
        idle_seconds: u64,
    ) -> io::Result<Self> {
        if conf.listen.port() == 0 {
            return Err(bad("TUIC requires a nonzero listen port"));
        }
        let credential = Arc::new(Credentials {
            idle: conf.udp_idle_timeout_seconds.unwrap_or(idle_seconds),
            full_cone: conf.udp_full_cone,
            keys: users.build(
                format!("tuic@{}", conf.listen),
                &conf.users,
                [
                    (&conf.password_env, conf.password.as_deref()),
                    (&conf.uuid_env, conf.uuid.as_deref()),
                    ("", None),
                ],
                [true, true, false],
                |user| {
                    Ok(Credential {
                        uuid: user.uuid()?,
                        password: user.password()?,
                    })
                },
                |v| &v.uuid[..],
            )?,
        });
        let mut tls = make_quic_tls_config(&conf.certificate, &conf.private_key)?;
        tls.alpn_protocols = if conf.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            conf.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        if conf.zero_rtt_handshake {
            tls.max_early_data_size = u32::MAX;
        }
        let crypto = QuicServerConfig::try_from(tls).map_err(net_error)?;
        let mut quic = ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(idle_seconds.max(2)))
                .map_err(net_error)?,
        ));
        match conf.congestion_control.as_deref().unwrap_or("cubic") {
            "cubic" => {
                transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
            }
            "bbr" => {
                transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
            }
            "new_reno" | "new-reno" => {
                transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
            }
            "brutal" => {
                let down = conf
                    .down_mbps
                    .filter(|&m| m > 0)
                    .ok_or_else(|| bad("TUIC brutal congestion-control requires down-mbps > 0"))?;
                transport.congestion_controller_factory(Arc::new(
                    crate::brutal::BrutalConfig::new(down.saturating_mul(125_000)),
                ));
            }
            _ => return Err(bad("unsupported TUIC congestion-control")),
        }
        crate::quic_socket::configure_transport(&mut transport, None, conf.down_mbps, 1024);
        quic.transport_config(Arc::new(transport));
        Ok(Self {
            tag: conf.tag.clone().unwrap_or_else(|| "tuic".to_owned()),
            quic,
            credential,
            zero_rtt: conf.zero_rtt_handshake,
        })
    }
    pub async fn run(
        self,
        endpoint: Endpoint,
        conf: Arc<Config>,
        rules: Arc<Vec<Rule>>,
        limit: crate::runtime::Limit,
    ) -> io::Result<()> {
        let channels = Arc::new(Semaphore::new(conf.max_connections.min(512)));
        let assoc = Arc::new(Semaphore::new(conf.max_connections.min(512)));
        let tag = Arc::new(self.tag);

        loop {
            tokio::select! {
                incoming=endpoint.accept()=>{
                    let Some(incoming) = incoming else {
                        break;
                    };
                    let Ok((permit, pre_auth)) = limit.acquire_ip(incoming.remote_address().ip()) else {
                        crate::stats::inc(&crate::stats::TUIC.capacity);
                        incoming.refuse();
                        continue;
                    };
                    let (conf, rules, credential, channels, assoc, zero_rtt, tag) = (
                        conf.clone(),
                        rules.clone(),
                        self.credential.clone(),
                        channels.clone(),
                        assoc.clone(),
                        self.zero_rtt,
                        tag.clone(),
                    );
                    tokio::spawn(crate::runtime::scope_pre_auth(pre_auth, async move {
                        let _task = crate::stats::CounterGuard::enter(&crate::stats::ACTIVE_TASKS);
                        let _permit = permit;
                        let _ = crate::stats::TUIC
                            .connection
                            .observe(Stage::Quic, async move {
                                let hs = Duration::from_secs(conf.handshake_timeout_seconds);
                                let conn = if zero_rtt {
                                    let connecting = incoming.accept().map_err(net_error)?;
                                    match connecting.into_0rtt() {
                                        Ok((conn, _)) => conn,
                                        Err(connecting) => timeout(hs, connecting).await?.map_err(net_error)?,
                                    }
                                } else {
                                    timeout(hs, incoming).await?.map_err(net_error)?
                                };
                                let Some(_quic_lease) =
                                    crate::quic_socket::QuicConnLease::try_enter(conn.clone(), None)
                                else {
                                    crate::stats::inc(&crate::stats::TUIC.capacity);
                                    conn.close(0u32.into(), b"memory budget exhausted");
                                    return Err(io::ErrorKind::PermissionDenied.into());
                                };
                                mark(Stage::Auth);
                                handle(conn, &credential, &tag, conf, rules, channels, assoc).await
                            })
                            .await;
                    }));
                }
            }
        }
        Ok(())
    }
}
type Deferred = Vec<([u8; 2], quinn::RecvStream)>;
async fn authenticate(
    conn: &Connection,
    keys: &Credentials,
) -> io::Result<(Deferred, crate::users::Lease)> {
    let mut deferred = Vec::new();
    // A command may be sent in parallel, but nothing is forwarded before authentication.
    for _ in 0..8 {
        let mut stream = conn.accept_uni().await.map_err(net_error)?;
        let mut code = [0; 2];
        if AsyncReadExt::read_exact(&mut stream, &mut code)
            .await
            .is_err()
        {
            continue;
        }
        // Leave bodies in the transport until authentication succeeds.
        // The existing eight-command cap and handshake deadline still apply.
        if matches!(code, [VERSION, PACKET | DISSOCIATE]) {
            deferred.push((code, stream));
            continue;
        }
        if code != [VERSION, AUTH] {
            let _ = stream.stop(0u32.into());
            continue;
        }
        let mut claimed = Zeroizing::new([0u8; 48]);
        AsyncReadExt::read_exact(&mut stream, &mut claimed[..]).await?;
        let (key, account) = keys
            .keys
            .iter()
            .find(|(k, _)| bool::from(claimed[..16].ct_eq(&k.uuid[..])))
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let mut proof = Zeroizing::new([0; 32]);
        conn.export_keying_material(&mut proof[..], &key.uuid[..], key.password.as_bytes())
            .map_err(|_| bad("TUIC TLS exporter unavailable"))?;
        if bool::from(claimed[..16].ct_eq(&key.uuid[..]) & claimed[16..].ct_eq(&proof[..])) {
            return Ok((deferred, account.enter()?));
        }
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Err(io::ErrorKind::PermissionDenied.into())
}
async fn handle(
    conn: Connection,
    keys: &Credentials,
    tag: &str,
    conf: Arc<Config>,
    rules: Arc<Vec<Rule>>,
    channels: Arc<Semaphore>,
    assoc: Arc<Semaphore>,
) -> io::Result<()> {
    let hs = Duration::from_secs(conf.handshake_timeout_seconds);
    let (deferred, lease) = timeout(hs, authenticate(&conn, keys))
        .await
        .map_err(io::Error::from)
        .and_then(|v| v)
        .inspect_err(|_| {
            conn.close(1u32.into(), b"authentication required");
        })?;
    mark(Stage::Session);
    let traffic = udp::run(
        conn.clone(),
        conf.clone(),
        rules.clone(),
        assoc,
        deferred,
        lease.0.clone(),
        keys.idle,
        keys.full_cone,
        tag.to_owned(),
    );
    let tcp = async {
        let mut streams = JoinSet::new();
        loop {
            tokio::select! {
                next=conn.accept_bi()=>{
                    let (mut send,recv)=next.map_err(net_error)?;
                    if let Ok(permit)=channels.clone().try_acquire_owned(){
                        let conf=conf.clone();let rules=rules.clone();let tag=tag.to_owned();
                        let account = lease.0.clone();
                        streams.spawn(async move {
                            let result = crate::stats::TUIC
                                .stream
                                .observe(
                                    Stage::Command,
                                    open(
                                        tokio::io::join(recv, send),
                                        &conf,
                                        &rules,
                                        &tag,
                                        permit,
                                        account,
                                    ),
                                )
                                .await;
                            if result.as_ref().is_err_and(|e| !crate::stats::is_idle(e)) {
                                crate::stats::inc(&crate::stats::TUIC.errors);
                            }
                        });
                    } else {crate::stats::inc(&crate::stats::TUIC.capacity);let _=send.reset(1u32.into());}
                }
                _=streams.join_next(), if !streams.is_empty()=>{}
            }
        }
    };
    let result = tokio::select! {r=traffic=>r,r=tcp=>r};
    crate::endings::quic_session(result, &conn)
}
async fn destination<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Target>> {
    let atyp = match r.read_u8().await? {
        0 => 3,
        1 => 1,
        2 => 4,
        255 => return Ok(None),
        _ => return Err(bad("invalid TUIC address type")),
    };
    read_target(r, atyp, false).await.map(Some)
}
async fn open<S: AsyncRead + AsyncWrite + Unpin + 'static>(
    mut stream: S,
    conf: &Config,
    rules: &[Rule],
    tag: &str,
    _permit: OwnedSemaphorePermit,
    account: crate::users::Account,
) -> io::Result<()> {
    let hs = Duration::from_secs(conf.handshake_timeout_seconds);
    let target = timeout(hs, async {
        let mut code = [0; 2];
        stream.read_exact(&mut code).await?;
        if code != [VERSION, CONNECT] {
            return Err(bad("invalid TUIC TCP command"));
        }
        destination(&mut stream)
            .await?
            .ok_or_else(|| bad("missing TUIC TCP destination"))
    })
    .await??;
    let ctx = RouteContext {
        port: target.port,
        network: Some(NetKind::Tcp),
        inbound: Some(tag),
        user: Some(account.name()),
        protocol: None,
    };
    mark(Stage::Dial);
    let route = timeout(
        Duration::from_secs(conf.connect_timeout_seconds),
        connect_for(&target, conf, rules, &ctx),
    )
    .await?
    .map_err(crate::outbound::dial_error)?;
    mark(Stage::Relay);
    crate::transfer_sized(
        stream,
        account.meter(route.stream),
        Duration::from_secs(conf.idle_timeout_seconds),
        conf.relay_buffer_bytes,
    )
    .await
}

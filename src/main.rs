use anyhow::{Context, Result};
use log::{error, info, warn};
use serde::Deserialize;
use simplelog::{
    ColorChoice, CombinedLogger, ConfigBuilder, LevelFilter, TermLogger, TerminalMode, WriteLogger,
};
use snmp2::{Oid, SyncSession, Value, pdu::Pdu, v3};
use std::{fs::File, net::UdpSocket, str::FromStr, thread, time::Duration};
use time::macros::format_description;

#[derive(Debug, Deserialize)]
struct Config {
    log: LogConfig,
    trap: TrapConfig,
    polling: PollingConfig,
}

#[derive(Debug, Deserialize)]
struct LogConfig {
    file: String,
    level: String,
}

#[derive(Debug, Deserialize, Clone)]
struct TrapConfig {
    bind: String,
    #[serde(default)]
    v3_users: Vec<V3User>,
}

#[derive(Debug, Deserialize, Clone)]
struct V3User {
    username: String,
    #[serde(default)]
    auth_protocol: Option<String>,
    #[serde(default)]
    auth_password: Option<String>,
    #[serde(default)]
    priv_protocol: Option<String>,
    #[serde(default)]
    priv_password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PollingConfig {
    default_frequency_secs: u64,
    devices: Vec<DeviceConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "version", rename_all = "lowercase")]
enum DeviceConfig {
    V2c {
        name: String,
        address: String,
        community: String,
        #[serde(default)]
        oids: Vec<String>,
        #[serde(default)]
        frequency_secs: Option<u64>,
    },
    V3 {
        name: String,
        address: String,
        v3: V3User,
        #[serde(default)]
        oids: Vec<String>,
        #[serde(default)]
        frequency_secs: Option<u64>,
    },
}

fn main() -> Result<()> {
    // Ruta del config por arg --config o default "config.yaml"
    let args: Vec<String> = std::env::args().collect();
    let cfg_path = args
        .iter()
        .skip_while(|s| s != &"--config")
        .nth(1)
        .map(|s| s.as_str())
        .unwrap_or("config.yaml");

    let cfg: Config = {
        let bytes = std::fs::read(cfg_path)
            .with_context(|| format!("No se pudo leer el archivo de config: {}", cfg_path))?;
        serde_yaml::from_slice(&bytes).context("YAML inválido")?
    };

    init_logger(&cfg)?;

    info!("SNMP agent iniciado. Leyendo config de {}", cfg_path);

    // Hilo receptor de traps
    {
        let trap_cfg = cfg.trap.clone();
        thread::spawn(move || {
            run_trap_receiver(trap_cfg);
        });
    }

    // Hilos de polling: uno por dispositivo
    for dev in cfg.polling.devices.clone() {
        let default_freq = cfg.polling.default_frequency_secs;
        thread::spawn(move || {
            if let Err(e) = run_device_poller(dev, default_freq) {
                error!("Poller terminó con error: {e:#}");
            }
        });
    }

    // Mantener proceso vivo
    loop {
        thread::park();
    }
}

fn init_logger(cfg: &Config) -> Result<()> {
    let mut builder = ConfigBuilder::new();
    builder
        .set_time_offset_to_local()
        .map_err(|_| anyhow::anyhow!("No se pudo ajustar zona horaria del logger"))?;
    builder.set_time_format_custom(format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]"
    ));

    let level = match cfg.log.level.to_lowercase().as_str() {
        "trace" => LevelFilter::Trace,
        "debug" => LevelFilter::Debug,
        "info" => LevelFilter::Info,
        "warn" => LevelFilter::Warn,
        "error" => LevelFilter::Error,
        _ => LevelFilter::Info,
    };

    CombinedLogger::init(vec![
        TermLogger::new(
            level,
            builder.build(),
            TerminalMode::Mixed,
            ColorChoice::Auto,
        ),
        WriteLogger::new(
            level,
            builder.build(),
            File::create(&cfg.log.file)
                .with_context(|| format!("No se pudo crear log {}", cfg.log.file))?,
        ),
    ])?;

    Ok(())
}

fn run_trap_receiver(cfg: TrapConfig) {
    info!("Escuchando traps en {}", cfg.bind);
    let socket = match UdpSocket::bind(&cfg.bind) {
        Ok(s) => s,
        Err(e) => {
            error!("No se pudo bindear socket de traps en {}: {e}", cfg.bind);
            return;
        }
    };
    loop {
        let mut buf = [0u8; 2048];
        match socket.recv_from(&mut buf) {
            Ok((size, src)) => {
                let data = &buf[..size];

                // 1) Intentar como v1/v2/v2c
                match Pdu::from_bytes(data) {
                    Ok(pdu) => {
                        if let Err(e) = log_trap_v1v2(src.to_string(), pdu) {
                            warn!("Fallo al loguear trap v1/v2 de {src}: {e}");
                        }
                        continue;
                    }
                    Err(_) => {
                        // seguir e intentar v3
                    }
                }

                // 2) Intentar v3 con cada usuario configurado
                let mut parsed = false;
                for mut sec in cfg
                    .v3_users
                    .iter()
                    .filter_map(|u| build_v3_security(u))
                    .collect::<Vec<_>>()
                {
                    let username = String::from_utf8_lossy(sec.username()).to_string();
                    match Pdu::from_bytes_with_security(data, Some(&mut sec)) {
                        Ok(pdu) => {
                            if let Err(e) = log_trap_v3(src.to_string(), pdu, username) {
                                warn!("Fallo al loguear trap v3 de {src}: {e}");
                            }
                            parsed = true;
                            break;
                        }
                        Err(_e) => {
                            // probar con el siguiente user
                        }
                    }
                }
                if !parsed {
                    warn!(
                        "Trap no reconocido / no autenticado desde {src} (¿faltan usuarios v3 correctos?)"
                    );
                }
            }
            Err(e) => {
                warn!("Error recibiendo trap: {e}");
            }
        }
    }
}

fn log_trap_v1v2(src: String, pdu: Pdu<'_>) -> Result<()> {
    let version = format!("{:?}", pdu.version()?);
    info!(
        "TRAP src={} ver={} community={} varbinds={}",
        src,
        version,
        std::str::from_utf8(pdu.community).unwrap_or("<bin>"),
        vb_to_string(&mut pdu.varbinds.clone())
    );
    Ok(())
}

fn log_trap_v3(src: String, pdu: Pdu<'_>, username: String) -> Result<()> {
    let version = format!("{:?}", pdu.version()?);
    info!(
        "TRAP v3 src={} user={} ver={} msg_id={} varbinds={}",
        src,
        username,
        version,
        pdu.v3_msg_id,
        vb_to_string(&mut pdu.varbinds.clone())
    );
    Ok(())
}

fn vb_to_string(vbs: &mut snmp2::Varbinds<'_>) -> String {
    // formateo sencillo clave=valor;clave2=valor2...
    let mut parts = Vec::new();
    while let Some((oid, val)) = vbs.next() {
        let key = oid.to_string(); // OID "1.3.6..."
        let val_str = format_value(&val);
        parts.push(format!("{key}={val_str}"));
    }
    parts.join(";")
}

fn format_value(val: &Value) -> String {
    match val {
        Value::OctetString(b) => String::from_utf8_lossy(b).to_string(),
        other => format!("{other:?}"),
    }
}

fn build_v3_security(u: &V3User) -> Option<v3::Security> {
    let mut sec = v3::Security::new(
        u.username.as_bytes(),
        u.auth_password.clone().unwrap_or_default().as_bytes(),
    );
    if let Some(proto) = u.auth_protocol.as_ref().and_then(|s| parse_auth_proto(s)) {
        sec = sec.with_auth_protocol(proto);
        // AuthPriv si hay cifrado, sino AuthNoPriv
        if let (Some(cp), Some(pp)) = (
            u.priv_protocol.as_ref().and_then(|s| parse_cipher(s)),
            u.priv_password.as_ref(),
        ) {
            sec = sec.with_auth(v3::Auth::AuthPriv {
                cipher: cp,
                privacy_password: pp.as_bytes().to_vec(),
            });
        } else {
            sec = sec.with_auth(v3::Auth::AuthNoPriv);
        }
    } else {
        // NoAuthNoPriv
        sec = sec.with_auth(v3::Auth::NoAuthNoPriv);
    }
    Some(sec)
}

fn parse_auth_proto(s: &str) -> Option<v3::AuthProtocol> {
    match s.to_ascii_lowercase().as_str() {
        "md5" => Some(v3::AuthProtocol::Md5),
        "sha1" => Some(v3::AuthProtocol::Sha1),
        "sha224" => Some(v3::AuthProtocol::Sha224),
        "sha256" => Some(v3::AuthProtocol::Sha256),
        "sha384" => Some(v3::AuthProtocol::Sha384),
        "sha512" => Some(v3::AuthProtocol::Sha512),
        _ => None,
    }
}

fn parse_cipher(s: &str) -> Option<v3::Cipher> {
    match s.to_ascii_lowercase().as_str() {
        "des" => Some(v3::Cipher::Des),
        "aes128" => Some(v3::Cipher::Aes128),
        "aes192" => Some(v3::Cipher::Aes192),
        "aes256" => Some(v3::Cipher::Aes256),
        _ => None,
    }
}

fn run_device_poller(dev: DeviceConfig, default_freq: u64) -> Result<()> {
    match dev {
        DeviceConfig::V2c {
            name,
            address,
            community,
            oids,
            frequency_secs,
        } => {
            let freq = frequency_secs.unwrap_or(default_freq);
            info!("Poller v2c para {name} cada {freq}s a {address}");
            loop {
                if let Err(e) = poll_v2c(&name, &address, &community, &oids) {
                    warn!("Poll v2c falló en {name}@{address}: {e:#}");
                }
                thread::sleep(Duration::from_secs(freq));
            }
        }
        DeviceConfig::V3 {
            name,
            address,
            v3,
            oids,
            frequency_secs,
        } => {
            let freq = frequency_secs.unwrap_or(default_freq);
            info!(
                "Poller v3 para {name} cada {freq}s a {address} (user={})",
                v3.username
            );
            let sec = build_v3_security(&v3).context("Config v3 inválida")?;
            loop {
                if let Err(e) = poll_v3(&name, &address, &sec, &oids) {
                    warn!("Poll v3 falló en {name}@{address}: {e:#}");
                }
                thread::sleep(Duration::from_secs(freq));
            }
        }
    }
}

fn poll_v2c(name: &str, address: &str, community: &str, oids: &[String]) -> Result<()> {
    let timeout = Some(Duration::from_secs(3));
    let mut sess = SyncSession::new_v2c(address, community.as_bytes(), timeout, 1)
        .with_context(|| format!("No se pudo crear sesión v2c a {address}"))?;

    let oid_parsed: Vec<Oid> = oids
        .iter()
        .map(|s| Oid::from_str(s).map_err(|e| anyhow::anyhow!("Error parsing OID {}: {:?}", s, e)))
        .collect::<Result<_>>()?;
    
    // Poll each OID individually since get() expects a single OID
    let mut all_varbinds = Vec::new();
    for oid in &oid_parsed {
        match sess.get(oid) {
            Ok(resp) => {
                let mut vbs = resp.varbinds;
                while let Some((oid, val)) = vbs.next() {
                    all_varbinds.push(format!("{}={}", oid, format_value(&val)));
                }
            }
            Err(e) => warn!("Error getting OID {} from {}: {}", oid, address, e),
        }
    }
    
    info!(
        "POLL v2c device={} addr={} varbinds={}",
        name,
        address,
        all_varbinds.join(";")
    );
    Ok(())
}

fn poll_v3(name: &str, address: &str, security: &v3::Security, oids: &[String]) -> Result<()> {
    let timeout = Some(Duration::from_secs(10));
    let mut sess = SyncSession::new_v3(address, timeout, 1, security.clone())
        .with_context(|| format!("No se pudo crear sesión v3 a {address}"))?;

    // Engine discovery es crítico para SNMPv3
    sess.init().with_context(|| format!("Error en engine discovery para {address}"))?;

    let oid_parsed: Vec<Oid> = oids
        .iter()
        .map(|s| Oid::from_str(s).map_err(|e| anyhow::anyhow!("Error parsing OID {}: {:?}", s, e)))
        .collect::<Result<_>>()?;
    
    // Poll each OID individually since get() expects a single OID
    let mut all_varbinds = Vec::new();
    for oid in &oid_parsed {
        let resp = match sess.get(oid) {
            Ok(r) => r,
            // Si cambia engine boots/time (p.ej. tras reboot), el crate sugiere reintentar
            Err(snmp2::Error::AuthUpdated) => sess.get(oid)?,
            Err(e) => {
                warn!("Error getting OID {} from {}: {}", oid, address, e);
                continue;
            }
        };
        
        let mut vbs = resp.varbinds;
        while let Some((oid, val)) = vbs.next() {
            all_varbinds.push(format!("{}={}", oid, format_value(&val)));
        }
    }
    
    info!(
        "POLL v3 device={} addr={} user={} varbinds={}",
        name,
        address,
        String::from_utf8_lossy(security.username()),
        all_varbinds.join(";")
    );
    Ok(())
}

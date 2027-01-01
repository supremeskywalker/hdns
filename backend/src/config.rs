use std::{env, net::IpAddr, path::PathBuf};

pub struct Config {
    pub host: IpAddr,
    pub port: u16,
    pub database_url: String,
    pub encryption_key_file: PathBuf,
    pub public_origin: String,
    pub secure_cookies: bool,
}

impl Config {
    pub fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let database_url = match env::var("DATABASE_URL") {
            Ok(value) => value,
            Err(_) => {
                let password_file = env::var("HDNS_DATABASE_PASSWORD_FILE")?;
                let password = std::fs::read_to_string(password_file)?;
                let mut address = url::Url::parse("postgresql://hdns@postgres:5432/hdns")?;
                address.set_host(Some(
                    &env::var("PGHOST").unwrap_or_else(|_| "postgres".into()),
                ))?;
                address
                    .set_port(Some(
                        env::var("PGPORT")
                            .unwrap_or_else(|_| "5432".into())
                            .parse()?,
                    ))
                    .map_err(|_| "invalid PGPORT")?;
                address
                    .set_username(&env::var("PGUSER").unwrap_or_else(|_| "hdns".into()))
                    .map_err(|_| "invalid PGUSER")?;
                address
                    .set_password(Some(password.trim()))
                    .map_err(|_| "invalid database password")?;
                address.set_path(&env::var("PGDATABASE").unwrap_or_else(|_| "hdns".into()));
                address.to_string()
            }
        };
        let public_origin =
            env::var("HDNS_PUBLIC_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".into());
        let origin = url::Url::parse(&public_origin)?;
        if !matches!(origin.scheme(), "http" | "https")
            || origin.origin().ascii_serialization() != public_origin
        {
            return Err(
                "HDNS_PUBLIC_ORIGIN must be an http(s) origin without a trailing slash".into(),
            );
        }
        Ok(Self {
            host: env::var("HDNS_HOST")
                .unwrap_or_else(|_| "0.0.0.0".into())
                .parse()?,
            port: env::var("HDNS_PORT")
                .unwrap_or_else(|_| "8080".into())
                .parse()?,
            database_url,
            encryption_key_file: env::var_os("HDNS_ENCRYPTION_KEY_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("data/encryption.key")),
            secure_cookies: origin.scheme() == "https",
            public_origin,
        })
    }
}

use std::{env, net::IpAddr, str::FromStr};

pub struct Config {
    pub host: IpAddr,
    pub port: u16,
}

impl Config {
    pub fn from_env() -> Self {
        let host = env::var("HDNS_HOST")
            .ok()
            .and_then(|value| IpAddr::from_str(&value).ok())
            .unwrap_or_else(|| IpAddr::from([0, 0, 0, 0]));

        let port = env::var("HDNS_PORT")
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .unwrap_or(8080);

        Self { host, port }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let config = Config {
            host: IpAddr::from([0, 0, 0, 0]),
            port: 8080,
        };

        assert_eq!(config.port, 8080);
        assert_eq!(config.host.to_string(), "0.0.0.0");
    }
}

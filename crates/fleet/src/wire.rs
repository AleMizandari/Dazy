//! What servers say to each other, and how it is framed on the connection:
//! a four-byte length, then the message in postcard.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_FRAME: usize = 4 << 20;

/// A ban as the shield shares it: an address, or its network, for `secs` more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ban {
    pub addr: IpAddr,
    pub network: bool,
    pub secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    pub addr: IpAddr,
    pub port: u16,
    pub left: bool,
}

/// What a new server is given when it joins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    pub inviter: String,
    pub authority_cert: String,
    pub authority_key: String,
    /// The fleet but the inviter, whose address the new server dialled.
    pub members: Vec<Member>,
    /// Secrets every server must share, as `NAME=value` pairs.
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Message {
    Join { secret: [u8; 32], id: String, port: u16 },
    Welcome(Box<Welcome>),
    Refused(String),
    Hello { id: String, port: u16 },
    Members(Vec<Member>),
    Bans(Vec<Ban>),
    Ask { query: u64, ips: Vec<IpAddr> },
    Answer { query: u64, found: Vec<(IpAddr, String)> },
    Found(Vec<(IpAddr, String)>),
    Ping,
}

pub async fn write(stream: &mut (impl AsyncWrite + Unpin), message: &Message) -> std::io::Result<()> {
    let body = postcard::to_stdvec(message).map_err(std::io::Error::other)?;
    stream.write_all(&(body.len() as u32).to_be_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}

pub async fn read(stream: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Message> {
    let len = stream.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::other(format!("a message of {len} bytes")));
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    postcard::from_bytes(&body).map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn messages_survive_the_connection() {
        let messages = [
            Message::Hello { id: "a1".into(), port: 7700 },
            Message::Bans(vec![Ban { addr: "192.0.2.1".parse().unwrap(), network: false, secs: 60 }]),
            Message::Answer { query: 7, found: vec![("2001:db8::".parse().unwrap(), "0:0:DE:3320:60:60".into())] },
        ];
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        for message in &messages {
            write(&mut client, message).await.unwrap();
        }
        for message in messages {
            assert_eq!(read(&mut server).await.unwrap(), message);
        }
    }

    #[tokio::test]
    async fn an_oversized_frame_is_refused_before_it_is_read() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_u32(MAX_FRAME as u32 + 1).await.unwrap();
        assert!(read(&mut server).await.is_err());
    }
}

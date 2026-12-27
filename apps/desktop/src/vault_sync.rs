//! Manual encrypted Vault synchronization. Transport construction, I/O and KDF run
//! exclusively on the sync thread. Never display remote response bodies or URLs.
use reqwest::{
    StatusCode, Url,
    blocking::{Client, RequestBuilder},
    header,
    redirect::Policy,
};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use std::{io::Read, time::Duration};
use vault_core::{
    SecretString,
    sync::{FolderTransport, MAX_SYNC_BYTES, RemoteBlob, SyncTransport},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Backend {
    #[default]
    Folder,
    Basic,
    Bearer,
    Presigned,
    S3,
}

#[derive(Clone, Default)]
pub struct Target {
    pub backend: Backend,
    pub endpoint: SecretString,
    pub put_url: SecretString,
    pub user: String,
    pub secret: SecretString,
    pub region: String,
}

const INVALID: &str = "请检查同步地址和认证信息";
const ERROR: &str = "无法连接同步服务，请检查网络和服务地址";
fn parse_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|_| INVALID)?;
    if !(url.scheme() == "https"
        || (url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("请使用不含账号密码的 HTTPS 地址".into());
    }
    Ok(url)
}

impl Target {
    pub fn open(self) -> Result<Box<dyn SyncTransport>, String> {
        if self.backend == Backend::Folder {
            return Ok(Box::new(FolderTransport::new(self.endpoint.expose())?));
        }
        let endpoint = parse_url(self.endpoint.expose())?;
        if self.backend == Backend::Presigned {
            let put = parse_url(self.put_url.expose())?;
            if put.origin() != endpoint.origin()
                || put.path() != endpoint.path()
                || put.query().is_none()
                || endpoint.query().is_none()
            {
                return Err("读写签名地址必须指向同一对象".into());
            }
        } else if self.secret.is_empty()
            || (self.backend != Backend::Bearer && self.user.trim().is_empty())
        {
            return Err(INVALID.into());
        }
        let (get, put) = match self.backend {
            Backend::Presigned => (endpoint, parse_url(self.put_url.expose())?),
            Backend::S3 => {
                let (bucket, object) = endpoint
                    .path()
                    .trim_start_matches('/')
                    .split_once('/')
                    .ok_or(INVALID)?;
                if bucket.is_empty()
                    || object.is_empty()
                    || self.region.trim().is_empty()
                    || endpoint.query().is_some()
                    || object.contains('%')
                {
                    return Err(
                        "请输入区域和完整的对象地址，路径使用英文、数字、横线或下划线".into(),
                    );
                }
                let bucket = Bucket::new(
                    endpoint.join("/").map_err(|_| INVALID)?,
                    UrlStyle::Path,
                    bucket.to_owned(),
                    self.region.clone(),
                )
                .map_err(|_| INVALID)?;
                let credentials = Credentials::new(self.user.clone(), self.secret.expose());
                let ttl = Duration::from_secs(300);
                (
                    bucket.get_object(Some(&credentials), object).sign(ttl),
                    bucket.put_object(Some(&credentials), object).sign(ttl),
                )
            }
            _ => (endpoint.clone(), endpoint),
        };
        let client = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(35))
            .build()
            .map_err(|_| ERROR)?;
        Ok(Box::new(HttpTransport {
            client,
            get,
            put,
            target: self,
        }))
    }
}

struct HttpTransport {
    client: Client,
    get: Url,
    put: Url,
    target: Target,
}
impl HttpTransport {
    fn authorize(&self, req: RequestBuilder) -> RequestBuilder {
        match self.target.backend {
            Backend::Basic => req.basic_auth(&self.target.user, Some(self.target.secret.expose())),
            Backend::Bearer => req.bearer_auth(self.target.secret.expose()),
            _ => req,
        }
    }
}

fn response_error(status: StatusCode) -> String {
    match status.as_u16() {
        401 | 403 => "同步认证失败，请检查凭据或签名有效期".into(),
        409 | 412 => "另一台设备已更新数据，请重新同步".into(),
        code => format!("同步服务返回异常状态（{code}）"),
    }
}
impl SyncTransport for HttpTransport {
    fn pull(&mut self) -> Result<Option<RemoteBlob>, String> {
        let response = self
            .authorize(self.client.get(self.get.clone()))
            .header(header::CACHE_CONTROL, "no-cache")
            .send()
            .map_err(|_| ERROR)?;
        match response.status() {
            StatusCode::NOT_FOUND => return Ok(None),
            StatusCode::OK => {}
            status => return Err(response_error(status)),
        }
        let revision = response
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .filter(|tag| {
                tag.len() >= 2
                    && tag.starts_with('"')
                    && tag.ends_with('"')
                    && !tag[1..tag.len() - 1].contains('"')
            })
            .ok_or("同步服务未提供可靠的版本标识，已停止同步")?
            .to_owned();
        let mut bytes = Vec::new();
        response
            .take(MAX_SYNC_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ERROR)?;
        if bytes.len() > MAX_SYNC_BYTES {
            return Err("同步文件超出大小限制".into());
        }
        Ok(Some(RemoteBlob { bytes, revision }))
    }
    fn push(&mut self, expected: Option<&str>, encrypted: &[u8]) -> Result<(), String> {
        let req = self.authorize(self.client.put(self.put.clone()));
        let req = match expected {
            Some(tag) => req.header(header::IF_MATCH, tag),
            None => req.header(header::IF_NONE_MATCH, "*"),
        };
        let status = req
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(encrypted.to_owned())
            .send()
            .map_err(|_| ERROR)?
            .status();
        match status.as_u16() {
            200 | 201 | 204 => Ok(()),
            _ => Err(response_error(status)),
        }
    }
}

mod form;
mod worker;
pub use form::SyncForm;
pub use worker::{Outcome, Reply, Request};
pub(crate) use worker::{Worker, now};

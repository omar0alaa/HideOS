//! Which logins belong to a page. Decided here, never by the extension:
//!
//! - Only `http:` and `https:`, on both sides. A stored URL without a scheme
//!   counts as `https:`.
//! - Hosts compare lower-cased, without trailing dots or a leading `www.`.
//! - A login matches when the page host equals the stored host, or when the
//!   stored host is a registrable domain (eTLD+1 on the public suffix list)
//!   and the page host is a subdomain of it. `github.com` matches
//!   `gist.github.com`; `a.example.com` doesn't match `b.example.com`.
//! - IP addresses and `localhost` match exactly, port included.
//! - A stored `https:` URL doesn't match an `http:` page.
//! - A stored URL with an explicit port needs the same port on the page.

use url::{Host, Url};

/// A parsed, normalised page or stored URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Site {
    https: bool,
    host: SiteHost,
    /// The URL's port, or the scheme's default.
    port: u16,
    /// Whether the URL spelled out a non-default port.
    explicit_port: bool,
    origin: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SiteHost {
    /// A DNS name, normalised.
    Domain(String),
    /// An IP address or `localhost`: only ever matched exactly.
    Exact(String),
}

/// How a login matched; exact host matches are listed first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Match {
    Exact,
    Subdomain,
}

impl Site {
    /// A page's top-level URL. `None` for anything but `http:`/`https:`.
    pub(crate) fn page(url: &str) -> Option<Site> {
        Self::from_url(&Url::parse(url.trim()).ok()?)
    }

    /// A URL stored on a login, which may lack a scheme (`github.com/login`).
    pub(crate) fn stored(url: &str) -> Option<Site> {
        let url = url.trim();
        if url.is_empty() {
            return None;
        }
        let parsed = if url.contains("://") {
            Url::parse(url)
        } else {
            Url::parse(&format!("https://{url}"))
        };
        Self::from_url(&parsed.ok()?)
    }

    fn from_url(url: &Url) -> Option<Site> {
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let host = match url.host()? {
            Host::Ipv4(ip) => SiteHost::Exact(ip.to_string()),
            Host::Ipv6(ip) => SiteHost::Exact(format!("[{ip}]")),
            Host::Domain(d) => {
                let d = d.trim_end_matches('.').to_ascii_lowercase();
                let d = match d.strip_prefix("www.") {
                    Some(rest) if !rest.is_empty() => rest.to_owned(),
                    _ => d,
                };
                if d.is_empty() {
                    return None;
                }
                if d == "localhost" {
                    SiteHost::Exact(d)
                } else {
                    SiteHost::Domain(d)
                }
            }
        };
        Some(Site {
            https,
            host,
            port: url.port_or_known_default()?,
            explicit_port: url.port().is_some(),
            origin: url.origin().ascii_serialization(),
        })
    }

    /// `https://github.com`, the form new logins are saved with.
    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    /// A short name for a new login's title: `github.com`, `localhost:3000`.
    pub(crate) fn display_host(&self) -> String {
        let host = match &self.host {
            SiteHost::Domain(d) | SiteHost::Exact(d) => d.clone(),
        };
        if self.explicit_port {
            format!("{host}:{}", self.port)
        } else {
            host
        }
    }

    /// Whether a login stored with URL `self` matches the page `page`.
    pub(crate) fn matches(&self, page: &Site) -> Option<Match> {
        if self.https && !page.https {
            return None;
        }
        match (&self.host, &page.host) {
            (SiteHost::Exact(a), SiteHost::Exact(b)) => {
                (a == b && self.port == page.port).then_some(Match::Exact)
            }
            (SiteHost::Domain(stored), SiteHost::Domain(host)) => {
                if self.explicit_port && self.port != page.port {
                    return None;
                }
                if stored == host {
                    Some(Match::Exact)
                } else if is_registrable(stored)
                    && host.len() > stored.len()
                    && host.ends_with(stored.as_str())
                    && host.as_bytes()[host.len() - stored.len() - 1] == b'.'
                {
                    Some(Match::Subdomain)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

/// Whether `host` is exactly a registrable domain (eTLD+1), like `github.com`
/// or `example.co.uk`, rather than a subdomain or a public suffix.
fn is_registrable(host: &str) -> bool {
    psl::domain_str(host) == Some(host)
}

/// The best match among a login's stored URLs.
pub(crate) fn best_match<'a>(
    urls: impl IntoIterator<Item = &'a String>,
    page: &Site,
) -> Option<Match> {
    urls.into_iter()
        .filter_map(|u| Site::stored(u)?.matches(page))
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(stored: &str, page: &str) -> Option<Match> {
        Site::stored(stored)
            .unwrap_or_else(|| panic!("stored {stored} didn't parse"))
            .matches(&Site::page(page).unwrap_or_else(|| panic!("page {page} didn't parse")))
    }

    #[test]
    fn exact_host() {
        assert_eq!(
            m("https://github.com/login", "https://github.com/"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("https://github.com", "https://github.com/a/b?c#d"),
            Some(Match::Exact)
        );
    }

    #[test]
    fn www_is_ignored_on_both_sides() {
        assert_eq!(
            m("https://www.github.com", "https://github.com/"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("https://github.com", "https://www.github.com/"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("https://www.github.com", "https://www.github.com/"),
            Some(Match::Exact)
        );
    }

    #[test]
    fn subdomains_of_a_registrable_domain() {
        assert_eq!(
            m("https://github.com", "https://gist.github.com/"),
            Some(Match::Subdomain)
        );
        assert_eq!(
            m("https://github.com", "https://a.b.github.com/"),
            Some(Match::Subdomain)
        );
        assert_eq!(
            m("https://example.co.uk", "https://login.example.co.uk/"),
            Some(Match::Subdomain)
        );
        // The reverse doesn't hold: a subdomain login stays on its subdomain.
        assert_eq!(m("https://gist.github.com", "https://github.com/"), None);
    }

    #[test]
    fn sibling_subdomains_dont_match() {
        assert_eq!(m("https://a.example.com", "https://b.example.com/"), None);
        assert_eq!(m("https://a.example.com", "https://x.a.example.com/"), None);
        assert_eq!(
            m("https://mail.google.com", "https://accounts.google.com/"),
            None
        );
    }

    #[test]
    fn public_suffixes_never_widen() {
        // github.io is on the private part of the list: each site is separate.
        assert_eq!(m("https://alice.github.io", "https://bob.github.io/"), None);
        assert_eq!(m("https://github.io", "https://alice.github.io/"), None);
        assert_eq!(m("https://co.uk", "https://example.co.uk/"), None);
    }

    #[test]
    fn lookalikes_dont_match() {
        assert_eq!(m("https://github.com", "https://github.com.evil.io/"), None);
        assert_eq!(m("https://github.com", "https://evilgithub.com/"), None);
        assert_eq!(m("https://github.com", "https://github.co/"), None);
        assert_eq!(m("https://github.com", "https://github.com@evil.io/"), None);
    }

    #[test]
    fn no_downgrade_from_https() {
        assert_eq!(m("https://github.com", "http://github.com/"), None);
        assert_eq!(m("https://github.com", "http://gist.github.com/"), None);
        // An http login may be used once the site moves to https.
        assert_eq!(
            m("http://example.com", "https://example.com/"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("http://example.com", "http://example.com/"),
            Some(Match::Exact)
        );
        // No scheme stored counts as https.
        assert_eq!(m("example.com", "http://example.com/"), None);
        assert_eq!(
            m("example.com/login", "https://example.com/"),
            Some(Match::Exact)
        );
    }

    #[test]
    fn ports() {
        assert_eq!(
            m("https://example.com:8443", "https://example.com:8443/"),
            Some(Match::Exact)
        );
        assert_eq!(m("https://example.com:8443", "https://example.com/"), None);
        assert_eq!(
            m("https://example.com:8443", "https://app.example.com:8443/"),
            Some(Match::Subdomain)
        );
        // No port stored: any port on the page.
        assert_eq!(
            m("https://example.com", "https://example.com:8443/"),
            Some(Match::Exact)
        );
        // The default port spelled out is no port.
        assert_eq!(
            m("https://example.com:443", "https://example.com/"),
            Some(Match::Exact)
        );
    }

    #[test]
    fn ips_and_localhost_match_exactly_with_port() {
        assert_eq!(
            m("http://192.168.1.1", "http://192.168.1.1/"),
            Some(Match::Exact)
        );
        assert_eq!(m("http://192.168.1.1", "http://192.168.1.1:8080/"), None);
        assert_eq!(m("http://192.168.1.1", "http://192.168.1.2/"), None);
        assert_eq!(
            m("http://localhost:3000", "http://localhost:3000/login"),
            Some(Match::Exact)
        );
        assert_eq!(m("http://localhost:3000", "http://localhost:5173/"), None);
        assert_eq!(m("http://localhost:3000", "http://localhost/"), None);
        assert_eq!(
            m("http://[::1]:8080", "http://[::1]:8080/"),
            Some(Match::Exact)
        );
        assert_eq!(m("http://127.0.0.1:3000", "http://localhost:3000/"), None);
        // An IP never matches a name, or the other way round.
        assert_eq!(m("http://1.2.3.4", "http://example.com/"), None);
        assert_eq!(
            m("localhost:3000", "https://localhost:3000/"),
            Some(Match::Exact)
        );
    }

    #[test]
    fn case_and_trailing_dots() {
        assert_eq!(
            m("https://GitHub.COM", "https://github.com/"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("https://github.com", "https://GIST.GitHub.com/"),
            Some(Match::Subdomain)
        );
        assert_eq!(
            m("https://github.com.", "https://github.com/"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("https://github.com", "https://github.com./"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("https://github.com", "https://gist.github.com./"),
            Some(Match::Subdomain)
        );
    }

    #[test]
    fn only_http_and_https() {
        assert!(Site::page("file:///C:/x.html").is_none());
        assert!(Site::page("chrome://settings").is_none());
        assert!(Site::page("about:blank").is_none());
        assert!(Site::page("not a url").is_none());
        assert!(Site::stored("ftp://example.com").is_none());
        assert!(Site::stored("android://com.example.app").is_none());
        assert!(Site::stored("").is_none());
        assert!(Site::stored("   ").is_none());
    }

    #[test]
    fn best_match_prefers_exact() {
        let page = Site::page("https://gist.github.com/").unwrap();
        let urls = vec![
            "https://github.com".to_string(),
            "https://gist.github.com".to_string(),
        ];
        assert_eq!(best_match(&urls, &page), Some(Match::Exact));
        let none: Vec<String> = Vec::new();
        assert_eq!(best_match(&none, &page), None);
        let junk = vec!["not a url at all ://".to_string()];
        assert_eq!(best_match(&junk, &page), None);
    }

    #[test]
    fn origin_and_display_host() {
        let page = Site::page("https://www.GitHub.com/login?x=1").unwrap();
        assert_eq!(page.origin(), "https://www.github.com");
        assert_eq!(page.display_host(), "github.com");
        let local = Site::page("http://localhost:3000/").unwrap();
        assert_eq!(local.origin(), "http://localhost:3000");
        assert_eq!(local.display_host(), "localhost:3000");
    }
}

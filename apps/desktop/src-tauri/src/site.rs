//! Which logins belong to a page. Decided here, never by the extension:
//!
//! - Only `http:` and `https:`, on both sides. A stored URL without a scheme
//!   counts as `https:`.
//! - Hosts compare lower-cased, without trailing dots; `www.example.com` and
//!   `example.com` are the same host.
//! - A login matches when the page host equals the stored host. The one
//!   widening: a stored URL that is just a registrable domain (eTLD+1 on the
//!   public suffix list), typed without scheme or path like `github.com`,
//!   also covers its subdomains, because the user chose it that way.
//!   `https://github.com` (the form the extension saves) stays on
//!   `github.com`; `a.example.com` never matches `b.example.com`.
//! - IP addresses and `localhost` only ever match exactly.
//! - Ports must be equal; a scheme's default port counts as no port.
//! - A stored `https:` URL doesn't match an `http:` page.

use url::{Host, Url};

/// A parsed, normalised page or stored URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Site {
    https: bool,
    host: SiteHost,
    /// The URL's port, if it isn't the scheme's default.
    port: Option<u16>,
    /// A stored bare registrable domain: its subdomains match too.
    covers_subdomains: bool,
    origin: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SiteHost {
    /// A DNS name, normalised, without a leading `www.`.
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
        Self::from_url(&Url::parse(url.trim()).ok()?, false)
    }

    /// A URL stored on a login, which may lack a scheme (`github.com/login`).
    pub(crate) fn stored(url: &str) -> Option<Site> {
        let url = url.trim();
        if url.is_empty() {
            return None;
        }
        if url.contains("://") {
            return Self::from_url(&Url::parse(url).ok()?, false);
        }
        // Only a bare host (`github.com`, maybe with a trailing slash) widens
        // to subdomains; a path, a port or anything else keeps it exact.
        let bare = !url
            .trim_end_matches('/')
            .contains(['/', ':', '?', '#', '@', '\\']);
        Self::from_url(&Url::parse(&format!("https://{url}")).ok()?, bare)
    }

    fn from_url(url: &Url, bare: bool) -> Option<Site> {
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let mut covers_subdomains = false;
        let host = match url.host()? {
            Host::Ipv4(ip) => SiteHost::Exact(ip.to_string()),
            Host::Ipv6(ip) => SiteHost::Exact(format!("[{ip}]")),
            Host::Domain(d) => {
                let raw = d.trim_end_matches('.').to_ascii_lowercase();
                if raw.is_empty() {
                    return None;
                }
                if raw == "localhost" {
                    SiteHost::Exact(raw)
                } else {
                    // `www.github.com` typed bare isn't a registrable domain,
                    // so it stays on github.com and www.github.com.
                    covers_subdomains = bare && is_registrable(&raw);
                    match raw.strip_prefix("www.") {
                        Some(rest) if !rest.is_empty() => SiteHost::Domain(rest.to_owned()),
                        _ => SiteHost::Domain(raw),
                    }
                }
            }
        };
        Some(Site {
            https,
            host,
            port: url.port(),
            covers_subdomains,
            origin: url.origin().ascii_serialization(),
        })
    }

    /// `https://www.github.com`: the page's exact scheme, host and port, the
    /// form new logins are saved with.
    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    /// Whether the page is `https:`, the only kind cards are filled on.
    #[cfg_attr(mobile, allow(dead_code))] // The browser extension is PC only.
    pub(crate) fn is_https(&self) -> bool {
        self.https
    }

    /// A short name for the site: `github.com`, `localhost:3000`. Titles new
    /// logins, and names the site a browser is allowed to fill on.
    pub(crate) fn display_host(&self) -> String {
        let host = match &self.host {
            SiteHost::Domain(d) | SiteHost::Exact(d) => d.as_str(),
        };
        match self.port {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        }
    }

    /// Whether a login stored with URL `self` matches the page `page`.
    pub(crate) fn matches(&self, page: &Site) -> Option<Match> {
        if self.https && !page.https {
            return None;
        }
        if self.port != page.port {
            return None;
        }
        match (&self.host, &page.host) {
            (SiteHost::Exact(a), SiteHost::Exact(b)) => (a == b).then_some(Match::Exact),
            (SiteHost::Domain(stored), SiteHost::Domain(host)) => {
                if stored == host {
                    Some(Match::Exact)
                } else if self.covers_subdomains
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
    best_site(urls, page).map(|(m, _)| m)
}

/// The best match among a login's stored URLs, with the stored URL that made it.
pub(crate) fn best_site<'a>(
    urls: impl IntoIterator<Item = &'a String>,
    page: &Site,
) -> Option<(Match, Site)> {
    urls.into_iter()
        .filter_map(|u| {
            let stored = Site::stored(u)?;
            Some((stored.matches(page)?, stored))
        })
        .min_by_key(|(m, _)| *m)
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
        assert_eq!(
            m("github.com/login", "https://github.com/"),
            Some(Match::Exact)
        );
    }

    #[test]
    fn www_is_the_same_host() {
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
        // ...but www doesn't widen to other subdomains.
        assert_eq!(
            m("https://www.github.com", "https://gist.github.com/"),
            None
        );
        assert_eq!(m("www.github.com", "https://gist.github.com/"), None);
    }

    #[test]
    fn a_full_url_stays_on_its_host() {
        // What the extension saves, and what browsers export.
        assert_eq!(m("https://github.com", "https://gist.github.com/"), None);
        assert_eq!(
            m("https://github.com/login", "https://api.github.com/"),
            None
        );
        assert_eq!(m("http://example.com", "https://login.example.com/"), None);
        // A bare domain with a path isn't bare.
        assert_eq!(m("github.com/login", "https://gist.github.com/"), None);
    }

    #[test]
    fn a_bare_registrable_domain_covers_subdomains() {
        assert_eq!(
            m("github.com", "https://gist.github.com/"),
            Some(Match::Subdomain)
        );
        assert_eq!(
            m("github.com/", "https://a.b.github.com/"),
            Some(Match::Subdomain)
        );
        assert_eq!(
            m("example.co.uk", "https://login.example.co.uk/"),
            Some(Match::Subdomain)
        );
        assert_eq!(
            m("github.com", "https://www.github.com/"),
            Some(Match::Exact)
        );
        // The reverse doesn't hold: a subdomain login stays on its subdomain.
        assert_eq!(m("gist.github.com", "https://github.com/"), None);
    }

    #[test]
    fn sibling_subdomains_dont_match() {
        assert_eq!(m("a.example.com", "https://b.example.com/"), None);
        assert_eq!(m("a.example.com", "https://x.a.example.com/"), None);
        assert_eq!(m("https://a.example.com", "https://b.example.com/"), None);
        assert_eq!(m("mail.google.com", "https://accounts.google.com/"), None);
    }

    #[test]
    fn public_suffixes_never_widen() {
        // github.io is on the private part of the list: each site is separate.
        assert_eq!(m("alice.github.io", "https://bob.github.io/"), None);
        assert_eq!(m("github.io", "https://alice.github.io/"), None);
        assert_eq!(m("co.uk", "https://example.co.uk/"), None);
    }

    #[test]
    fn lookalikes_dont_match() {
        for stored in ["github.com", "https://github.com"] {
            assert_eq!(m(stored, "https://github.com.evil.io/"), None);
            assert_eq!(m(stored, "https://evilgithub.com/"), None);
            assert_eq!(m(stored, "https://github.co/"), None);
            assert_eq!(m(stored, "https://github.com@evil.io/"), None);
            assert_eq!(m(stored, "https://wwwgithub.com/"), None);
        }
    }

    #[test]
    fn no_downgrade_from_https() {
        assert_eq!(m("https://github.com", "http://github.com/"), None);
        assert_eq!(m("github.com", "http://gist.github.com/"), None);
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
    fn ports_must_be_equal() {
        assert_eq!(
            m("https://example.com:8443", "https://example.com:8443/"),
            Some(Match::Exact)
        );
        assert_eq!(m("https://example.com:8443", "https://example.com/"), None);
        assert_eq!(
            m("https://example.com:8443", "https://app.example.com:8443/"),
            None
        );
        // No port stored: no port on the page either.
        assert_eq!(m("https://example.com", "https://example.com:8443/"), None);
        assert_eq!(m("example.com", "https://app.example.com:8443/"), None);
        // The default port spelled out is no port.
        assert_eq!(
            m("https://example.com:443", "https://example.com/"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("https://example.com", "https://example.com:443/"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("http://example.com:80", "https://example.com/"),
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
        assert_eq!(m("localhost", "https://app.localhost/"), None);
    }

    #[test]
    fn case_and_trailing_dots() {
        assert_eq!(
            m("https://GitHub.COM", "https://github.com/"),
            Some(Match::Exact)
        );
        assert_eq!(
            m("GitHub.com", "https://GIST.GitHub.com/"),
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
            m("github.com", "https://gist.github.com./"),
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
            "github.com".to_string(),
            "https://gist.github.com".to_string(),
        ];
        assert_eq!(best_match(&urls, &page), Some(Match::Exact));
        let (_, site) = best_site(&urls, &page).unwrap();
        assert_eq!(site.display_host(), "gist.github.com");
        let wide = vec!["github.com".to_string()];
        let (how, site) = best_site(&wide, &page).unwrap();
        assert_eq!(
            (how, site.display_host().as_str()),
            (Match::Subdomain, "github.com")
        );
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
        let ported = Site::page("https://example.com:8443/x").unwrap();
        assert_eq!(ported.origin(), "https://example.com:8443");
        assert_eq!(ported.display_host(), "example.com:8443");
        // The saved origin matches the page it came from, and only that host.
        let saved = Site::stored(ported.origin()).unwrap();
        assert_eq!(saved.matches(&ported), Some(Match::Exact));
        assert_eq!(
            saved.matches(&Site::page("https://example.com/").unwrap()),
            None
        );
    }
}

//! Known API key and token formats: recognising a pasted key fills in the
//! provider and env var name and links to where the key is managed.

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateKind {
    ApiKey,
    Token,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyTemplate {
    /// Stored as the entry's provider, e.g. `anthropic`.
    pub id: &'static str,
    pub name: &'static str,
    /// Key prefixes; empty when the provider's keys have no recognisable shape.
    pub prefixes: &'static [&'static str],
    pub env_var: &'static str,
    pub kind: TemplateKind,
    pub manage_url: &'static str,
    /// Values this credential needs beside the main secret, e.g. an OAuth
    /// client ID. Offered as custom fields when adding an entry.
    pub extra_fields: &'static [TemplateField],
}

/// An extra field a template suggests; `secret` decides whether it's masked.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateField {
    pub name: &'static str,
    pub secret: bool,
}

const fn t(
    id: &'static str,
    name: &'static str,
    prefixes: &'static [&'static str],
    env_var: &'static str,
    kind: TemplateKind,
    manage_url: &'static str,
) -> KeyTemplate {
    tx(id, name, prefixes, env_var, kind, manage_url, &[])
}

/// [`t`] plus extra fields.
const fn tx(
    id: &'static str,
    name: &'static str,
    prefixes: &'static [&'static str],
    env_var: &'static str,
    kind: TemplateKind,
    manage_url: &'static str,
    extra_fields: &'static [TemplateField],
) -> KeyTemplate {
    KeyTemplate {
        id,
        name,
        prefixes,
        env_var,
        kind,
        manage_url,
        extra_fields,
    }
}

const fn plain(name: &'static str) -> TemplateField {
    TemplateField {
        name,
        secret: false,
    }
}

const fn hidden(name: &'static str) -> TemplateField {
    TemplateField { name, secret: true }
}

use TemplateKind::{ApiKey, Token};

pub const TEMPLATES: &[KeyTemplate] = &[
    t(
        "anthropic",
        "Anthropic",
        &["sk-ant-"],
        "ANTHROPIC_API_KEY",
        ApiKey,
        "https://console.anthropic.com/settings/keys",
    ),
    t(
        "openrouter",
        "OpenRouter",
        &["sk-or-"],
        "OPENROUTER_API_KEY",
        ApiKey,
        "https://openrouter.ai/keys",
    ),
    t(
        "openai",
        "OpenAI",
        &["sk-proj-", "sk-svcacct-", "sk-admin-", "sk-"],
        "OPENAI_API_KEY",
        ApiKey,
        "https://platform.openai.com/api-keys",
    ),
    t(
        "github",
        "GitHub",
        &["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
        "GITHUB_TOKEN",
        Token,
        "https://github.com/settings/tokens",
    ),
    t(
        "gitlab",
        "GitLab",
        &["glpat-"],
        "GITLAB_TOKEN",
        Token,
        "https://gitlab.com/-/user_settings/personal_access_tokens",
    ),
    t(
        "huggingface",
        "Hugging Face",
        &["hf_"],
        "HF_TOKEN",
        Token,
        "https://huggingface.co/settings/tokens",
    ),
    t(
        "groq",
        "Groq",
        &["gsk_"],
        "GROQ_API_KEY",
        ApiKey,
        "https://console.groq.com/keys",
    ),
    t(
        "xai",
        "xAI",
        &["xai-"],
        "XAI_API_KEY",
        ApiKey,
        "https://console.x.ai",
    ),
    t(
        "google",
        "Google Cloud / Gemini",
        &["AIza"],
        "GOOGLE_API_KEY",
        ApiKey,
        "https://console.cloud.google.com/apis/credentials",
    ),
    tx(
        "google_oauth",
        "Google OAuth (Drive, Gmail…)",
        &["GOCSPX-"],
        "GOOGLE_CLIENT_SECRET",
        ApiKey,
        "https://console.cloud.google.com/apis/credentials",
        &[plain("Client ID")],
    ),
    // The main secret here is the access key ID, which is what the AKIA/ASIA
    // prefixes and AWS_ACCESS_KEY_ID name, so the extra field is its partner.
    tx(
        "aws",
        "AWS access key",
        &["AKIA", "ASIA"],
        "AWS_ACCESS_KEY_ID",
        ApiKey,
        "https://console.aws.amazon.com/iam/home#/security_credentials",
        &[hidden("Secret access key")],
    ),
    tx(
        "stripe",
        "Stripe",
        &["sk_live_", "sk_test_", "rk_live_", "rk_test_"],
        "STRIPE_SECRET_KEY",
        ApiKey,
        "https://dashboard.stripe.com/apikeys",
        &[plain("Publishable key"), hidden("Webhook signing secret")],
    ),
    tx(
        "twilio",
        "Twilio",
        &[],
        "TWILIO_AUTH_TOKEN",
        Token,
        "https://console.twilio.com/us1/account/manage-account/general-settings",
        &[plain("Account SID")],
    ),
    t(
        "slack",
        "Slack",
        &["xoxb-", "xoxp-", "xoxa-", "xoxe-"],
        "SLACK_TOKEN",
        Token,
        "https://api.slack.com/apps",
    ),
    t(
        "npm",
        "npm",
        &["npm_"],
        "NPM_TOKEN",
        Token,
        "https://www.npmjs.com/",
    ),
    t(
        "pypi",
        "PyPI",
        &["pypi-"],
        "PYPI_API_TOKEN",
        Token,
        "https://pypi.org/manage/account/token/",
    ),
    t(
        "digitalocean",
        "DigitalOcean",
        &["dop_v1_"],
        "DIGITALOCEAN_TOKEN",
        Token,
        "https://cloud.digitalocean.com/account/api/tokens",
    ),
    t(
        "sendgrid",
        "SendGrid",
        &["SG."],
        "SENDGRID_API_KEY",
        ApiKey,
        "https://app.sendgrid.com/settings/api_keys",
    ),
    t(
        "linear",
        "Linear",
        &["lin_api_"],
        "LINEAR_API_KEY",
        ApiKey,
        "https://linear.app/settings/account/security",
    ),
    t(
        "notion",
        "Notion",
        &["ntn_", "secret_"],
        "NOTION_API_KEY",
        ApiKey,
        "https://www.notion.so/my-integrations",
    ),
    t(
        "mistral",
        "Mistral",
        &[],
        "MISTRAL_API_KEY",
        ApiKey,
        "https://console.mistral.ai/api-keys",
    ),
    t(
        "vercel",
        "Vercel",
        &[],
        "VERCEL_TOKEN",
        Token,
        "https://vercel.com/account/tokens",
    ),
    t(
        "cloudflare",
        "Cloudflare",
        &[],
        "CLOUDFLARE_API_TOKEN",
        Token,
        "https://dash.cloudflare.com/profile/api-tokens",
    ),
    // DeepSeek keys start with a bare `sk-`, which OpenAI already claims.
    t(
        "deepseek",
        "DeepSeek",
        &[],
        "DEEPSEEK_API_KEY",
        ApiKey,
        "https://platform.deepseek.com/api_keys",
    ),
    t(
        "together",
        "Together AI",
        &[],
        "TOGETHER_API_KEY",
        ApiKey,
        "https://api.together.ai/settings/projects/~current/api-keys",
    ),
    t(
        "fireworks",
        "Fireworks AI",
        &[],
        "FIREWORKS_API_KEY",
        ApiKey,
        "https://app.fireworks.ai/settings/users/api-keys",
    ),
    t(
        "replicate",
        "Replicate",
        &["r8_"],
        "REPLICATE_API_TOKEN",
        Token,
        "https://replicate.com/account/api-tokens",
    ),
    t(
        "elevenlabs",
        "ElevenLabs",
        &[],
        "ELEVENLABS_API_KEY",
        ApiKey,
        "https://elevenlabs.io/app/settings/api-keys",
    ),
    t(
        "cohere",
        "Cohere",
        &[],
        "CO_API_KEY",
        ApiKey,
        "https://dashboard.cohere.com/api-keys",
    ),
    t(
        "netlify",
        "Netlify",
        &["nfp_"],
        "NETLIFY_AUTH_TOKEN",
        Token,
        "https://app.netlify.com/user/applications#personal-access-tokens",
    ),
    t(
        "render",
        "Render",
        &["rnd_"],
        "RENDER_API_KEY",
        ApiKey,
        "https://dashboard.render.com/u/settings",
    ),
    t(
        "heroku",
        "Heroku",
        &["HRKU-"],
        "HEROKU_API_KEY",
        Token,
        "https://dashboard.heroku.com/account/applications",
    ),
    t(
        "sentry",
        "Sentry",
        &["sntryu_", "sntrys_"],
        "SENTRY_AUTH_TOKEN",
        Token,
        "https://sentry.io/settings/account/api/auth-tokens/",
    ),
    t(
        "circleci",
        "CircleCI",
        &["CCIPAT_"],
        "CIRCLE_TOKEN",
        Token,
        "https://app.circleci.com/settings/user/tokens",
    ),
    t(
        "supabase",
        "Supabase",
        &["sbp_"],
        "SUPABASE_ACCESS_TOKEN",
        Token,
        "https://supabase.com/dashboard/account/tokens",
    ),
    t(
        "discord",
        "Discord bot",
        &[],
        "DISCORD_BOT_TOKEN",
        Token,
        "https://discord.com/developers/applications",
    ),
    t(
        "telegram",
        "Telegram bot",
        &[],
        "TELEGRAM_BOT_TOKEN",
        Token,
        "https://t.me/BotFather",
    ),
    t(
        "dropbox",
        "Dropbox",
        &[],
        "DROPBOX_ACCESS_TOKEN",
        Token,
        "https://www.dropbox.com/developers/apps",
    ),
    t(
        "mailgun",
        "Mailgun",
        &[],
        "MAILGUN_API_KEY",
        ApiKey,
        "https://app.mailgun.com/",
    ),
    t(
        "resend",
        "Resend",
        &["re_"],
        "RESEND_API_KEY",
        ApiKey,
        "https://resend.com/api-keys",
    ),
    t(
        "postmark",
        "Postmark",
        &[],
        "POSTMARK_SERVER_TOKEN",
        Token,
        "https://account.postmarkapp.com/servers",
    ),
];

/// The template whose longest prefix matches, so `sk-ant-…` beats `sk-`.
pub fn detect(secret: &str) -> Option<&'static KeyTemplate> {
    let secret = secret.trim();
    TEMPLATES
        .iter()
        .flat_map(|t| t.prefixes.iter().map(move |p| (t, *p)))
        .filter(|(_, prefix)| secret.starts_with(prefix) && secret.len() > prefix.len())
        .max_by_key(|(_, prefix)| prefix.len())
        .map(|(t, _)| t)
}

/// Matches an entry's provider field by id or display name.
pub fn for_provider(provider: &str) -> Option<&'static KeyTemplate> {
    let provider = provider.trim();
    TEMPLATES
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(provider) || t.name.eq_ignore_ascii_case(provider))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_wins() {
        assert_eq!(detect("sk-ant-api03-xyz").unwrap().id, "anthropic");
        assert_eq!(detect("sk-or-v1-abc").unwrap().id, "openrouter");
        assert_eq!(detect("sk-proj-abc").unwrap().id, "openai");
        assert_eq!(detect("sk-abc").unwrap().id, "openai");
        assert_eq!(
            detect("  github_pat_11AB ").unwrap().env_var,
            "GITHUB_TOKEN"
        );
        assert_eq!(detect("AKIAIOSFODNN7EXAMPLE").unwrap().id, "aws"); // hide:allow (AWS's documented example key)
        assert!(detect("sk-").is_none(), "a bare prefix isn't a key");
        assert!(detect("hunter2").is_none());
    }

    #[test]
    fn newer_prefixes_dont_steal_existing_keys() {
        for (key, id) in [
            ("r8_abc", "replicate"),
            ("nfp_abc", "netlify"),
            ("rnd_abc", "render"),
            ("HRKU-abc", "heroku"),
            ("sntryu_abc", "sentry"),
            ("sntrys_abc", "sentry"),
            ("CCIPAT_abc", "circleci"),
            ("sbp_abc", "supabase"),
            ("re_abc", "resend"),
            // Older formats keep their owners.
            ("sk-ant-api03-x", "anthropic"),
            ("sk-abc", "openai"),
            ("sk_live_abc", "stripe"),
            ("rk_test_abc", "stripe"),
            ("lin_api_abc", "linear"),
            ("xoxb-1", "slack"),
        ] {
            assert_eq!(detect(key).map(|t| t.id), Some(id), "{key}");
        }
        let prefixes: Vec<&str> = TEMPLATES
            .iter()
            .flat_map(|t| t.prefixes.iter().copied())
            .collect();
        for (i, p) in prefixes.iter().enumerate() {
            assert!(!prefixes[..i].contains(p), "{p} is claimed twice");
        }
    }

    #[test]
    fn provider_lookup_and_catalog_sanity() {
        assert_eq!(for_provider("GitHub").unwrap().id, "github");
        assert_eq!(for_provider("hugging face").unwrap().id, "huggingface");
        assert_eq!(for_provider("google_oauth").unwrap().extra_fields.len(), 1);
        for (i, t) in TEMPLATES.iter().enumerate() {
            assert!(
                !TEMPLATES[..i].iter().any(|o| o.id == t.id),
                "{} is listed twice",
                t.id
            );
            assert!(crate::profile::is_valid_env_var(t.env_var), "{}", t.id);
            assert!(t.manage_url.starts_with("https://"), "{}", t.id);
            for (i, field) in t.extra_fields.iter().enumerate() {
                assert!(!field.name.trim().is_empty(), "{}", t.id);
                assert!(
                    !t.extra_fields[..i]
                        .iter()
                        .any(|f| f.name.eq_ignore_ascii_case(field.name)),
                    "{} repeats {:?}",
                    t.id,
                    field.name
                );
            }
        }
    }
}

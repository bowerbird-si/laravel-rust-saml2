//! Quick start: the README shows this program, and CI builds and runs it.

use laravel_rust_saml2::{
    AuthnRequestOptions, IdpConfig, Saml2Auth, Saml2ClientConfig, SpConfig, X509Certificate,
    validate_relay_state,
};

// Public-only self-signed X.509 test certificate (no private key).
const EXAMPLE_IDP_CERT_B64: &str = concat!(
    "MIIDmjCCAoKgAwIBAgIBADANBgkqhkiG9w0BAQsFADBmMR8wHQYDVQQDDBZpZHAt",
    "dGVzdC0xLmV4YW1wbGUuY29tMQswCQYDVQQGEwJBVTETMBEGA1UECAwKU29tZS1T",
    "dGF0ZTEhMB8GA1UECgwYSW50ZXJuZXQgV2lkZ2l0cyBQdHkgTHRkMB4XDTI2MTIw",
    "NzExMTA1N1oXDTM2MTIwNDExMTA1N1owZjEfMB0GA1UEAwwWaWRwLXRlc3QtMS5l",
    "eGFtcGxlLmNvbTELMAkGA1UEBhMCQVUxEzARBgNVBAgMClNvbWUtU3RhdGUxITAf",
    "BgNVBAoMGEludGVybmV0IFdpZGdpdHMgUHR5IEx0ZDCCASIwDQYJKoZIhvcNAQEB",
    "BQADggEPADCCAQoCggEBAJzFTvFQsN2p7XTGeXUImdY0KNHMCZszJQ3M9McHZKs9",
    "R77b8HSFmm1+kA5oANw6kPfuXK0oU/6W/JfsgRpfiQubPnePFNaP5zCrhErf4TeW",
    "p5NWqi/Ur7lLi7V0IcVCyXS3kkdzk9/lwspsGd35hcw2Jij/0v4tcutJPBkwVnbR",
    "Y3+wQ5LEa/hbNSVPNrvQnUyWb9+NfC/Dzu5a8Nv23lptSrdAgxNh5TxNQvoDHudc",
    "JyxJD3tuwEHxHoQgvmI9LlDU6Bdj63xQS7yT7CpJ6A+sOVaht4XO20LQjfu/4eUH",
    "gvb9jayQq59gbr9HMLSROcRmzDoBX1e9TaaDEcQ6g7ECAwEAAaNTMFEwHQYDVR0O",
    "BBYEFG3IObITV2L11VMAsyBTQ+kNnfRFMB8GA1UdIwQYMBaAFG3IObITV2L11VMA",
    "syBTQ+kNnfRFMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBADUU",
    "wlMQ7N5tsjaGigTyQlOIgVbTUJQa2hzBoH9Kb1U1l/rDAf51g+uzJCdWcavDT6kz",
    "vvAbNXZ2RYve2bpg0N1vBcUQDZfcdibzN+eiiVoH4iWOF8Zlye3qEnM0MJq+NUwT",
    "p+WuSk+2/lj6AJyFmKzfG08DR2wGTsqebSVgFJ+mecMYjepRI27Ys/nQjxvD7/al",
    "o6cfYb0odlBat+RENWQ3RQOsURXz3NrrpRWybszQRQdsrp03Lj8eKqcrkKIEAAe9",
    "SEdmh92DsxzBZzUNWLb/DGUu6qzpSRx5w4QH1HW2ws+6S7f72LtlsBDy++6o3xWx",
    "x+a14XRyfM++Dr/vIvU="
);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sp = SpConfig::new(
        "https://sp.example.com/saml2/metadata",
        "https://sp.example.com/saml2/acs",
    );
    let idp_cert = X509Certificate::from_pem_or_base64(EXAMPLE_IDP_CERT_B64)?;
    let idp = IdpConfig::new(
        "https://idp.example.com/metadata",
        "https://idp.example.com/sso",
        vec![idp_cert],
    );

    let auth = Saml2Auth::from_config(Saml2ClientConfig::new(sp, idp))?;
    let metadata = auth.metadata()?;

    let mut login_opts = AuthnRequestOptions::new();
    login_opts.relay_state = Some(validate_relay_state("/dashboard", &["https://sp.example.com"])?);
    let login = auth.login(&login_opts)?;

    println!("SP metadata bytes: {}", metadata.len());
    println!("AuthnRequest ID: {}", login.id);
    println!(
        "Redirect target: {}",
        login.redirect_url.split('?').next().unwrap_or("")
    );
    Ok(())
}

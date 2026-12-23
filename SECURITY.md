# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch and the latest minor release series.

| Version | Supported |
|---|---|
| `main` / latest `0.x` | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, please use GitHub's private vulnerability reporting feature:

- Go to the **Security** tab of `goncalosoaresdev/oxide-gateway` and click **"Report a vulnerability"** (GitHub Private Vulnerability Reporting).

Please include as much of the following as possible:

- A clear description of the vulnerability and its potential impact (e.g., auth cache poisoning, header spoofing / bypass, HTTP request smuggling, rate-limit bypass, or DoS).
- Steps to reproduce or a minimal proof of concept.
- Affected version, `gateway.toml` configuration (redacting secrets), and upstream transport (TCP or Unix socket).

## Disclosure Process

- We aim to acknowledge private reports within **72 hours**.
- Once validated, we will develop and test a fix privately, coordinate a release tag, and publish a GitHub Security Advisory crediting the reporter (unless anonymity is requested).

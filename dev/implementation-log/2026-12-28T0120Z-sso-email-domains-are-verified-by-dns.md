# SSO email domains are verified by DNS

> **Date:** 2026-12-28
> **Branch:** `claude/sso-domain-proof`

An organization proves that it controls an SSO email domain by a TXT record, and SSO discovery uses a domain once it is verified. Rules: PLAN.md §7.2, "Proof of an email domain".

- **Method.** It follows `draft-ietf-dnsop-domain-verification-techniques-14`: a TXT record at a name of the product's own, a random value per organization and domain, no public suffixes. GitHub, Atlassian, Docker, GitLab, Microsoft Entra, WorkOS and SonarQube Cloud all use a TXT record.
- **One check, no expiry.** Products differ here: WorkOS checks once, Atlassian and GitLab check again periodically. A periodic check adds a job that can take a domain away during a DNS outage, and a verified domain alone signs nobody in, so there is none.
- **Listing is not claiming.** The primary key is `(domain, sso_connection_id)`, and a partial unique index allows one verified row per domain. Listing a domain that another organization lists is not refused any more.
- **The setting stores nothing.** With `SSO_DOMAIN_VERIFICATION=false` domains count without being marked as verified, so turning it on again leaves no unproven domain behind.
- **DNSSEC.** Go's resolver does not report whether an answer was validated. The operator's resolvers decide that, which getting-started.md says.
- **The app role can update only `verified_at`** of `sso_email_domains`.
- **Tests** use Go's real resolver against a small DNS server on the loopback address, so a missing name, a failing server and a value split over several strings are the resolver's real answers.

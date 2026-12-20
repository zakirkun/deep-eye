//! Classic module checks ported from Python modules/* (api_security, business_logic,
//! authentication, file_upload, websocket, nosql_injection, http_smuggling,
//! race_condition, log4shell, oauth_testing, mass_assignment, prototype_pollution,
//! directory_bruteforce, port_scanner, subdomain_takeover, cache_poisoning,
//! saml_attacks, openapi, ml anomaly, mobile static/plist/ssl-pin/ai-chain).

pub mod web;
pub mod infra;
pub mod mobile;

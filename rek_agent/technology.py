"""Evidence-based application technology fingerprints and research guidance."""
from __future__ import annotations


def fingerprint(headers: dict, body: str, url: str = "") -> list[str]:
    headers = {str(key).lower(): str(value) for key, value in (headers or {}).items()}
    low = (body or "").lower()
    server = " ".join(headers.get(name, "") for name in ("server", "x-powered-by", "via")).lower()
    cookies = headers.get("set-cookie", "").lower()
    technologies = set()

    def add(condition, name):
        if condition:
            technologies.add(name)

    add("cloudflare" in server or "cf-ray" in headers or "cf-cache-status" in headers, "cloudflare")
    add("amazons3" in server or "s3" in server or "x-amz" in server, "aws-s3")
    add("cloudfront" in server or "x-amz-cf" in server, "aws-cloudfront")
    add("api gateway" in server or "x-amzn" in server or "missing authentication token" in low, "aws-api-gateway")
    add("openresty" in server or "nginx" in server, "nginx")
    add("apache" in server, "apache")
    add("__next_data__" in low or "/_next/" in low, "nextjs")
    add("data-reactroot" in low or "react" in low or "/static/js/" in low, "react")
    add("ng-version" in low or "ng-app" in low or "angular" in low, "angular")
    add("data-v-" in low or "vue" in low, "vue")
    add("__gatsby" in low or "gatsby" in low, "gatsby")
    add("wp-content" in low or "wordpress" in low, "wordpress-php")
    add("jsessionid" in cookies or "spring" in low or "whitelabel error" in low, "java-spring")
    add("asp.net" in server or "asp.net" in low or "aspnet" in cookies, "dotnet")
    add("laravel" in cookies or "laravel" in low, "laravel-php")
    add("php" in server or ".php" in url.lower(), "php")
    add("express" in server or "x-powered-by: express" in server, "node-express")
    add("graphql" in low, "graphql")
    add("openapi" in low or "swagger" in low, "openapi")
    add("content-security-policy" in headers and "report-uri" in headers.get("content-security-policy", "").lower(), "csp-reporting")
    if technologies & {"nextjs", "gatsby"}:
        technologies.add("react")
    return sorted(technologies)


def guidance(technologies: list[str]) -> list[str]:
    tech = set(technologies)
    output = []
    if tech & {"react", "nextjs", "angular", "vue", "gatsby"}:
        output.append("SPA: inspect source maps, route constants, service clients, tenant configuration and auth-state handling before probing parameters.")
    if "nextjs" in tech:
        output.append("Next.js: distinguish client routes from server/API actions and validate authorization on server handlers, not rendered UI alone.")
    if "java-spring" in tech:
        output.append("Java/Spring: prioritize observed controller/API behavior, object authorization and parser differentials; avoid generic actuator spraying.")
    if "dotnet" in tech:
        output.append(".NET: review request validation, object state, ViewState/identity boundaries and error behavior only when observed.")
    if tech & {"php", "wordpress-php", "laravel-php"}:
        output.append("PHP: map include/router/session behavior and encoding/error differentials; avoid unverified file-read or upload claims.")
    if tech & {"node-express", "nextjs"}:
        output.append("Node: inspect route middleware, async authorization, JSON parser differences and client/server trust boundaries.")
    if "aws-api-gateway" in tech:
        output.append("API Gateway: compare missing/invalid authentication, resource/method mappings and fixed CORS origins; do not treat gateway errors as origin vulnerabilities.")
    if tech & {"aws-s3", "aws-cloudfront"}:
        output.append("Static cloud hosting: distinguish public SPA assets from sensitive files and avoid treating public JavaScript as a secret by itself.")
    if "cloudflare" in tech:
        output.append("Cloudflare: record edge-403 limits separately from origin behavior; do not bypass controls or report a block page as an application flaw.")
    if "graphql" in tech:
        output.append("GraphQL: inspect schema/operation authorization, aliases, batching and object-level access with bounded synthetic queries.")
    if "openapi" in tech:
        output.append("OpenAPI: use documented methods/parameters and object ownership to select experiments; do not fuzz undocumented methods automatically.")
    return output

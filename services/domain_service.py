
import re
import dns.resolver


def validate_domain(domain):

    domain = domain.strip().lower().rstrip(".")

    if len(domain) > 253:
        raise ValueError("Domain name is too long.")

    if not re.fullmatch(
        r"(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z]{2,63}",
        domain
    ):
        raise ValueError("Enter a valid domain name.")

    return domain


def get_dns_records(domain):

    domain = validate_domain(domain)

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    record_types = [
        "A",
        "AAAA",
        "MX",
        "NS",
        "TXT"
    ]

    results = {}

    for record_type in record_types:

        try:

            answers = resolver.resolve(
                domain,
                record_type
            )

            results[record_type] = [
                answer.to_text()
                for answer in answers
            ]

        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout
        ):

            results[record_type] = []

    return results

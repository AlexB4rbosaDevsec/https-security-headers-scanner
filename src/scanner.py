import socket
import ssl
from urllib.parse import urlparse

import requests

from src.models import TLSInfo


class HTTPSScanner:
    USER_AGENT = "HTTPS-Security-Headers-Scanner/2.0"

    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    def scan(self, target: str) -> dict:
        target = self._normalize_url(target)

        parsed = urlparse(target)

        if parsed.scheme != "https":
            raise ValueError("Target must use HTTPS.")

        if not parsed.hostname:
            raise ValueError("Invalid target URL.")

        response = requests.get(
            target,
            timeout=self.timeout,
            allow_redirects=True,
            headers={
                "User-Agent": self.USER_AGENT,
            },
        )

        final_url = response.url
        final_parsed = urlparse(final_url)

        tls_info = self._check_tls(
            final_parsed.hostname,
            final_parsed.port or 443,
        )

        return {
            "url": final_url,
            "status_code": response.status_code,
            "headers": dict(response.headers),
            "set_cookie_headers": response.raw.headers.getlist(
                "Set-Cookie"
            ),
            "tls": tls_info,
        }

    @staticmethod
    def _normalize_url(target: str) -> str:
        target = target.strip()

        if not target:
            raise ValueError("Target cannot be empty.")

        if not target.startswith(("http://", "https://")):
            target = f"https://{target}"

        return target

    @staticmethod
    def _check_tls(hostname: str, port: int) -> TLSInfo:
        context = ssl.create_default_context()

        try:
            with socket.create_connection(
                (hostname, port),
                timeout=10,
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=hostname,
                ) as secure_socket:

                    return TLSInfo(
                        valid=True,
                        hostname_match=True,
                        tls_version=secure_socket.version(),
                        cipher=(
                            secure_socket.cipher()[0]
                            if secure_socket.cipher()
                            else None
                        ),
                    )

        except ssl.CertificateError as error:
            return TLSInfo(
                valid=False,
                hostname_match=False,
                error=str(error),
            )

        except ssl.SSLCertVerificationError as error:
            return TLSInfo(
                valid=False,
                hostname_match=False,
                error=str(error),
            )

        except (socket.timeout, socket.error, OSError) as error:
            return TLSInfo(
                valid=False,
                hostname_match=False,
                error=str(error),
            )
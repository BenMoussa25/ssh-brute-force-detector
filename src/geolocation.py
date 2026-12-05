"""Optional offline country lookup using a GeoLite2 database."""

from pathlib import Path
from typing import Optional

try:
    import geoip2.database
except ImportError:
    geoip2 = None


class GeoLocator:
    def __init__(self, database_path: Path):
        self.database_path = Path(database_path)
        self.reader = None
        self.lookup_method = None
        self.error_message = "geolocation database not configured"

        if geoip2 is None:
            self.error_message = "geoip2 package is not installed"
            return

        if not self.database_path.is_file():
            self.error_message = f"database not found: {self.database_path}"
            return

        try:
            self.reader = geoip2.database.Reader(str(self.database_path))
            database_type = self.reader.metadata().database_type
            if "City" in database_type or "Enterprise" in database_type:
                self.lookup_method = self.reader.city
            else:
                self.lookup_method = self.reader.country
            self.error_message = ""
        except (OSError, RuntimeError, ValueError):
            self.error_message = f"could not open database: {self.database_path}"

    @property
    def available(self) -> bool:
        return self.reader is not None

    def get_country(self, ip: str) -> Optional[str]:
        if self.reader is None or self.lookup_method is None:
            return None

        try:
            response = self.lookup_method(ip)
            return response.country.name or response.country.iso_code
        except (RuntimeError, TypeError, ValueError):
            return None

    def close(self) -> None:
        if self.reader is not None:
            self.reader.close()
            self.reader = None

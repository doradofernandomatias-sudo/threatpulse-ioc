import json
import os
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import httpx

from threatpulse.http import HTTP, FetchError
from threatpulse.sources import Source, T

BAD_DATA = (ValueError, KeyError, TypeError, EOFError)
MAX_FEED_BYTES = 128 * 1024 * 1024


@dataclass
class Refresh:
    state: str
    error: str | None = None


class Cache:
    def __init__(self, root: Path | None = None):
        override = os.environ.get("THREATPULSE_CACHE_DIR")
        self.root = (
            root
            if root is not None
            else (
                Path(override).expanduser() if override else Path.home() / ".cache" / "threatpulse"
            )
        )

    def paths(self, source: Source) -> tuple[Path, Path]:
        folder = self.root / source.key
        return folder / "raw", folder / "meta.json"

    def metadata(self, path: Path) -> dict:
        try:
            result = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(result, dict):
                return result
        except (OSError, ValueError):
            pass
        return {}

    def state(self, source: Source) -> str:
        raw, meta = self.paths(source)
        if not raw.is_file():
            return "unavailable"
        stamp = self.metadata(meta).get("checked_at")
        if isinstance(stamp, (int, float)) and 0 <= time.time() - stamp < source.ttl:
            return "fresh"
        return "stale"

    def read(self, source: Source[T]) -> T:
        raw, _ = self.paths(source)
        try:
            result = source.parse(raw)
        except OSError as exc:
            raise FetchError("No readable cached data; run threatpulse update") from exc
        except BAD_DATA as exc:
            raise FetchError("Invalid cached data") from exc
        if not result:
            raise FetchError("No valid records in cached data")
        return result

    def refresh(self, source: Source, http: HTTP) -> Refresh:
        raw, meta = self.paths(source)
        before = self.state(source)
        if before == "fresh":
            return Refresh(before)
        conditional = {}
        if raw.is_file():
            previous = self.metadata(meta)
            for key, header in (("etag", "If-None-Match"), ("last_modified", "If-Modified-Since")):
                if isinstance(previous.get(key), str):
                    conditional[header] = previous[key]

        def consume(response: httpx.Response) -> Refresh:
            if response.status_code == 304:
                if not conditional or not raw.is_file():
                    raise FetchError("Unexpected HTTP 304 without cached data")
                self.read(source)
                state = "not modified"
            else:
                max_size = 0
                with temporary_file(raw.parent) as download:
                    with download.open("wb") as output:
                        for chunk in response.iter_bytes():
                            max_size += len(chunk)
                            if max_size > MAX_FEED_BYTES:
                                raise FetchError("Feed exceeded the download size limit")
                            output.write(chunk)
                    try:
                        parsed = source.parse(download)
                    except BAD_DATA as exc:
                        raise FetchError("Feed response did not match the expected format") from exc
                    if not parsed:
                        raise FetchError("Feed response contained no valid records")
                    download.replace(raw)
                state = "downloaded"

            metadata = {"checked_at": time.time()}
            for header, key, request_header in (
                ("ETag", "etag", "If-None-Match"),
                ("Last-Modified", "last_modified", "If-Modified-Since"),
            ):
                value = response.headers.get(header)
                if value is None and response.status_code == 304:
                    value = conditional.get(request_header)
                if value:
                    metadata[key] = value
            with temporary_file(raw.parent) as temp_meta:
                temp_meta.write_text(json.dumps(metadata), encoding="utf-8")
                temp_meta.replace(meta)
            return Refresh(state)

        try:
            raw.parent.mkdir(parents=True, exist_ok=True)
            return http.get(source.url, consume, headers=conditional)
        except (FetchError, OSError) as exc:
            message = str(exc) if isinstance(exc, FetchError) else "Local cache write failed"
            return Refresh(self.state(source), message)


@contextmanager
def temporary_file(directory: Path) -> Iterator[Path]:
    fd, name = tempfile.mkstemp(dir=directory)
    os.close(fd)
    path = Path(name)
    try:
        yield path
    finally:
        path.unlink(missing_ok=True)

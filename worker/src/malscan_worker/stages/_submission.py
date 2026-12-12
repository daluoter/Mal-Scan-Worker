"""Load database and queue adapters only for self-hosted child submissions."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from malscan_worker.db import create_artifact as create_artifact
    from malscan_worker.utils.submission import InternalJobSubmitter as InternalJobSubmitter
else:
    async def create_artifact(**fields: Any) -> dict[str, Any]:
        from malscan_worker.db import create_artifact as create

        return await create(**fields)

    class InternalJobSubmitter:
        @staticmethod
        async def get_instance() -> InternalJobSubmitter:
            from malscan_worker.utils.submission import InternalJobSubmitter as Submitter

            return await Submitter.get_instance()

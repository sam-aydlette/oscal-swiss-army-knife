from typing import List

from core.json_schema import SCHEMA_DATE, extra_fields
from core.ver import KINDS, Document, problems


def check(documents: List[Document]) -> int:
    """Check each file against FedRAMP's schema. Returns 1 if any file breaks it."""
    failed = False
    for document in documents:
        name, schema_file = KINDS[document.kind]
        found = problems(document)
        failed = failed or bool(found)
        result = f"{len(found)} problem{'s' if len(found) != 1 else ''}" if found else "valid"
        print(f"{document.path}: {name} ({document.label}), {result}")
        for path, message in found:
            print(f"  {path or '/'}: {message}")
        extra = extra_fields(document.data, schema_file)
        if extra:
            print(f"  Note: not in the schema, which is allowed: {', '.join(extra)}")
    print(f"\nChecked against the FedRAMP schemas dated {SCHEMA_DATE}.")
    return 1 if failed else 0

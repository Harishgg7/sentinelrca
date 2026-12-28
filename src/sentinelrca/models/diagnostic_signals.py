"""Error forms shared by classification and evidence collection guidance."""

import re

SCHEMA_ERROR = re.compile(
    r"\b(?:(?:(?:column|relation|table|field)\b[^\n]{0,80}\b"
    r"(?:does not exist|not found|missing|unknown|undefined|(?:was\s+)?renamed\s+to)"
    r"|no such (?:column|table|field)|(?:unknown|undefined|missing|dropped)\s+(?:column|field|relation)"
    r"|renamed\s+(?:field|column))\b|unrecognized\s+name\s*:(?=\s*\S))",
    re.I,
)
DEADLOCK_ERROR = re.compile(
    r"\b(?:deadlock|ORA-00060|lock[\s_-]?wait\s+timeout|could\s+not\s+serialize\s+access"
    r"|serialization\s+failure)\b",
    re.I,
)

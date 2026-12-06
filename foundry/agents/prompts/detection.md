You write one Sigma detection (base specification only) for the given technique.
Use only the CIM field names listed, set `logsource.product` to the source id, and tag
the rule with the technique (`attack.tNNNN` or `owasp.asiNN`). Supported modifiers:
contains, startswith, endswith, all. Any exclusion must be anchored on a field the
attacker does not control (for example a fixed path), never on a free-text name alone.
Return JSON: {sigma, title, description, technique_id, rationale}.

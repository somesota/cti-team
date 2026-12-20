### Knowledge base: OpenCTI

Read-only. What OpenCTI holds is context, never proof: a correlation is a hypothesis until a test
against the sample's code confirms it.

| Operation | Tool |
|---|---|
| Find an entity (malware, intrusion set, campaign, indicator) | `search_entities_by_name`, `get_entity_names` |
| Anything more precise | `validate_graphql_query`, then `execute_graphql_query` |
| Learn the schema before writing a query | `list_graphql_types`, `get_types_definitions`, `get_query_fields` |
| Which relationship types exist between two entity types | `get_stix_relationships_mapping` |

Traps:
- Investigations (workspaces of type `investigation`) are analyst context, read with a GraphQL query:
  keep those whose name or investigated entities match the family, the campaign or an indicator.
- Malware entities are matched on name and aliases: a lab family may already be merged into a
  MITRE entity. Check before proposing a name or an alias.
- ATT&CK technique ids in the platform follow its imported ATT&CK version, which can differ from the
  public site: verify an id here before citing it.
- Queries carry public identifiers only (hashes, network indicators, public names), never lab text.

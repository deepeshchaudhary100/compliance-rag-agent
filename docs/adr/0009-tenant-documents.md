# 0009: Each user's own documents, isolated by construction

## Context

The agent answers from public standards. The useful next question for a real team is
"does *our* policy meet this control?", which needs the user's own documents in the
same search, without any chance that one user's text reaches another user.

## Decision

- A separate SQLite file (`data/docs.db`) holds `docs` and `doc_chunks`. Every row has
  the owner's `user_id`, and every read and write filters on it in SQL.
- No route accepts a user id from the client. `/api/docs` takes the id from the signed-in
  session; the agent receives a `UserDocs` object already bound to that id, so the
  agent's code cannot ask for another user's rows.
- Search over a user's documents is hybrid like the main index (cosine over that user's
  vectors + BM25 built from the same rows, fused with RRF). Per user the corpus is tiny
  (at most 5 documents × 300 passages), so brute force is fast and avoids a shared vector
  collection that would need a metadata filter to stay correct.
- The agent's `search_controls` returns the user's passages first, then the standards, and
  tells the model they are untrusted data (a document could contain a prompt injection).
  Citations to them use IDs like `doc:12:0` and go through the same citation check.
- Limits: PDF, .txt or .md only; 2 MB; 5 documents; 300 passages each. Text is embedded
  before anything is written, so a failed upload leaves no partial rows.
- Deleting a document removes its text and vectors at once. Closing an account runs
  `python -m cra.tenant.docs delete-user <id>`.
- Only approved, signed-in users can keep documents; the owner's basic-auth login cannot
  (it has no user id to scope to).

## Consequences

- Isolation is covered by tests at the store and the HTTP level (`tests/tenant`,
  `tests/api/test_docs_api.py`): another user cannot list, search, read or delete.
- The design keeps working past a few users, but not past thousands of documents per user;
  at that point the per-user rows would move to a vector store with a mandatory tenant
  filter (pgvector with row-level security, for example).

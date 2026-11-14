# Intentionally vulnerable fixture

This tiny Python standard-library application reflects a query parameter into HTML without escaping it. It exists only as source for local scanner development and tests. It has no external dependencies and binds to `127.0.0.1` if run.

Do not expose it to a network or use it as a production example. BugRaiser does not currently run scanners against it.

```sh
python main.py
```

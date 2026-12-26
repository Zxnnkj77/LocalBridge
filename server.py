"""Compatibility entry point.

`python server.py` serves HTTP on 127.0.0.1:18765 at the tier set in ~/.localbridge/config.json
(ping-only unless configured), always behind the token check. Extra args are passed through, e.g.
`python server.py --tier read`.
"""
import sys

from localbridge.server import main

if __name__ == "__main__":
    sys.argv = [sys.argv[0], "serve", "--http", *sys.argv[1:]]
    main()

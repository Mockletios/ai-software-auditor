# live-shop

A sample shop that runs with only Python's standard library. The `profile/` folder is its profile, and also the
shortest example for writing a new one.

Bugs built into `shop.py`. Set `FIXED=1` to turn them all off:

1. `/reports` needs no login.
2. `/admin/users` does not check for an admin.
3. `/orders/{id}` shows other customers' orders.
4. `/tax` returns 500 when the amount is not a number.
5. The home page has a JavaScript error.
6. `/cart/{id}` sometimes loses data but still reports success.
7. `/redeem` accepts one code several times when called simultaneously.
8. `/search` has an XSS bug.

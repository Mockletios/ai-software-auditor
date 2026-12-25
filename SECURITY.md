# Reporting a vulnerability

Do not open a public issue. Go to the **Security** tab of the repo and choose **Report a vulnerability**. Only
the maintainers can read it.

The most important problems to report:

- audited source escapes from the sandbox, uses the network or reads files of the machine;
- audited source silences or lowers findings about itself;
- secrets end up in the report or in what is sent to AI;
- the report says that something was checked when the check did not run.

Include the smallest sample project that shows the problem. Do not send real source or keys. Only the latest
version on the `main` branch gets fixes.

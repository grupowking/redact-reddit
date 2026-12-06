# Approved Reddit OAuth access

Live operation requires both Reddit's approval for the use case and the account holder's authorization. Supply a user-authorized OAuth bearer issued to the application covered by that approval. The executor does not provision apps or obtain tokens. Use the platform-approved credential flow and keep the token in the process environment as REDDIT_APPROVED_OAUTH_TOKEN. Never put a token in a manifest, command-line argument, transcript or commit.

The implementation uses the documented OAuth Data API origin. Identity and comment lookup need the applicable identity and read scopes. Direct deletion requires edit. A successful identity call establishes the account represented by that token. It cannot establish that the application's registration and intended use were approved.

Reddit's October 8, 2026 notice says new requests for public API access closed on October 31, 2026. The November 10 notice lists January 12, 2027 for the start of access removal and March 2027 for the end of the remaining public access. Existing access is usable here only if Reddit expressly permits the application's use and the required actions. These notices name Devvit as the migration destination, and they do not establish this cross-history, owner-deletion use case as an approved Devvit capability.

For an account owner without an approved programmatic route, Reddit's help center documents direct comment deletion and a support path for large deletion requests. That is a first-party route independent of this executor.

- [Responsible Builder Policy](https://support.reddithelp.com/hc/en-us/articles/42728983564564-Responsible-Builder-Policy)
- [Reddit Data API Wiki and rate limits](https://support.reddithelp.com/hc/en-us/articles/16160319875092-Reddit-Data-API-Wiki)
- [OAuth API endpoint and scope reference](https://www.reddit.com/dev/api/)
- [October 8 migration notice](https://support.reddithelp.com/hc/en-us/articles/54353370049684-Changelog-October-8-2026)
- [November 10 migration notice](https://support.reddithelp.com/hc/en-us/articles/55472297340308-Changelog-November-10-2026)
- [Reddit Help on deleting comments and requesting assistance](https://support.reddithelp.com/hc/en-us/articles/360043483231-How-do-I-delete-a-comment)

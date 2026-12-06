/**
 * Why a private app's request failed when the fix is on the app's side: it is not registered
 * (its SDK registers again and retries). Sent as `error_reason` beside the OAuth `error`.
 */
export type OAuthErrorReason = "private_app_not_registered";

export class OAuthError extends Error {
  constructor(
    public readonly errorCode: string,
    public readonly errorDescription: string,
    public readonly status = 400,
    public readonly reason?: OAuthErrorReason,
  ) {
    super(errorDescription);
    this.name = "OAuthError";
  }

  /** The JSON error response body (RFC 6749 §5.2), with `error_reason` when there is one. */
  body(): { error: string; error_description: string; error_reason?: OAuthErrorReason } {
    return {
      error: this.errorCode,
      error_description: this.errorDescription,
      ...(this.reason ? { error_reason: this.reason } : {}),
    };
  }
}

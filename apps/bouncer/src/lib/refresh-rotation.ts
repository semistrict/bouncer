/**
 * Refresh-token rotation with a short overlap.
 *
 * A browser session refreshes while parallel requests carry the same refresh token: strict
 * single use would sign the user out at random (whichever response lands last wins). So a token
 * consumed by rotation stays redeemable by the same client for {@link REFRESH_ROTATION_OVERLAP_MS},
 * minting another fresh pair from the same grant. Presenting it after that window is reuse of a
 * rotated token, which revokes the token's whole family (every token descended from the same
 * authorization). Explicit revocation (logout, `/oauth/revoke`) is immediate and family-wide.
 */
export const REFRESH_ROTATION_OVERLAP_MS = 30_000;

export type RefreshRotationDecision =
  /** First use: mark the token rotated and mint a new pair. */
  | "rotate"
  /** Rotated moments ago (a concurrent request): mint another pair from the same grant. */
  | "overlap"
  /** Rotated longer ago than the overlap: replay of an old token; revoke the family. */
  | "reused";

export function decideRefreshRotation(
  rotatedAt: number | null,
  now: number,
): RefreshRotationDecision {
  if (rotatedAt === null) return "rotate";
  return now - rotatedAt <= REFRESH_ROTATION_OVERLAP_MS ? "overlap" : "reused";
}

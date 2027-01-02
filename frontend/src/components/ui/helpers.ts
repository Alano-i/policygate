export const MOBILE_DRAWER_MEDIA_QUERY = "(max-width: 1023px)";

/**
 * Returns true when a React node value will render visible content
 * (treats null, undefined, and boolean values as absent while keeping 0).
 */
export function hasRenderableNode(value: unknown): boolean {
  return value !== undefined && value !== null && typeof value !== "boolean";
}

/**
 * Determines whether a Drawer instance should behave as a focus-trapping modal.
 * Desktop complementary drawers remain non-blocking; mobile backdrop drawers
 * become modal on mobile viewports.
 */
export function isDrawerModal(
  role: "dialog" | "complementary",
  backdrop: "always" | "mobile" | "none",
  isMobileViewport: boolean
): boolean {
  return role === "dialog" || (backdrop === "mobile" && isMobileViewport);
}

export interface KeyboardOptionItem {
  value: string;
  disabled?: boolean;
}

/**
 * Resolves the next option index for SegmentedControl keyboard navigation
 * (ArrowLeft / ArrowRight / Home / End), skipping disabled options.
 * Returns -1 when the key is unhandled or no enabled options exist.
 */
export function resolveSegmentedNextIndex(
  options: readonly KeyboardOptionItem[],
  currentValue: string,
  focusedIndex: number,
  key: string
): number {
  if (key !== "ArrowLeft" && key !== "ArrowRight" && key !== "Home" && key !== "End") {
    return -1;
  }
  const enabled = options
    .map((opt, index) => ({ opt, index }))
    .filter(({ opt }) => !opt.disabled);
  if (enabled.length === 0) return -1;

  const focusedPos = enabled.findIndex(({ index }) => index === focusedIndex);
  const selectedPos = enabled.findIndex(({ opt }) => opt.value === currentValue);
  const currentPos = focusedPos >= 0 ? focusedPos : selectedPos;

  if (key === "Home") {
    return enabled[0].index;
  }
  if (key === "End") {
    return enabled[enabled.length - 1].index;
  }
  if (key === "ArrowRight") {
    return currentPos >= 0
      ? enabled[(currentPos + 1) % enabled.length].index
      : enabled[0].index;
  }
  return currentPos >= 0
    ? enabled[(currentPos - 1 + enabled.length) % enabled.length].index
    : enabled[enabled.length - 1].index;
}

/**
 * Resolves the next option index for OptionCardGrid radiogroup keyboard navigation
 * (ArrowLeft / ArrowUp / ArrowRight / ArrowDown), skipping disabled options.
 * Returns -1 when the key is unhandled or no enabled options exist.
 */
export function resolveOptionCardNextIndex(
  options: readonly KeyboardOptionItem[],
  currentValue: string,
  focusedIndex: number,
  key: string
): number {
  if (
    key !== "ArrowLeft" &&
    key !== "ArrowUp" &&
    key !== "ArrowRight" &&
    key !== "ArrowDown"
  ) {
    return -1;
  }
  const enabled = options
    .map((opt, index) => ({ opt, index }))
    .filter(({ opt }) => !opt.disabled);
  if (enabled.length === 0) return -1;

  const focusedPos = enabled.findIndex(({ index }) => index === focusedIndex);
  const selectedPos = enabled.findIndex(({ opt }) => opt.value === currentValue);
  const currentPos = focusedPos >= 0 ? focusedPos : selectedPos >= 0 ? selectedPos : 0;
  const delta = key === "ArrowRight" || key === "ArrowDown" ? 1 : -1;
  return enabled[(currentPos + delta + enabled.length) % enabled.length].index;
}

// Allocates until the worker heap cap is hit.
export default function hog() {
  const keep = [];
  for (;;) keep.push(new Array(1_000_000).fill(1));
}

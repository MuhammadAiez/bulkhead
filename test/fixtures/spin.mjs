// A CPU-bound tool that never returns. Only a worker can be stopped from outside.
export default function spin() {
  for (;;) {
    /* busy */
  }
}

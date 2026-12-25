import { getHeapStatistics } from "node:v8";
export default () => Math.round(getHeapStatistics().heap_size_limit / 2 ** 20);

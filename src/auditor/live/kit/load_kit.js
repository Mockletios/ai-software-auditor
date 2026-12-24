// Giới hạn tải do auditor đặt. File load.js của hồ sơ không tự chọn được mức tải.
import { Counter } from "k6/metrics";

export const BASE = __ENV.AUDIT_BASE_URL;
const lost = new Counter("audit_lost_writes");
const kept = new Counter("audit_kept_writes");

const seconds = Number(__ENV.AUDIT_SECONDS);
const ramp = Math.max(1, Math.floor(seconds / 5));
const users = Number(__ENV.AUDIT_USERS);

export const options = {
  scenarios: {
    load: {
      executor: "ramping-vus",
      startVUs: 1,
      stages: [
        { duration: `${ramp}s`, target: users },
        { duration: `${seconds - ramp}s`, target: users },
      ],
      gracefulStop: "15s",
      gracefulRampDown: "0s",
    },
  },
  summaryTrendStats: ["med", "p(95)", "p(99)", "max"],
};

/** Gọi sau khi đọc lại dữ liệu vừa ghi thành công. */
export function saved(same) {
  (same ? kept : lost).add(1);
}

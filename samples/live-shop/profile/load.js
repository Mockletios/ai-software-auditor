// Each user changes a cart, then reads it back.
import http from "k6/http";
import { sleep } from "k6";
import exec from "k6/execution";
import { BASE, options as shared, saved } from "/kit/load_kit.js";

export const options = shared;

export default function () {
  const params = { headers: { Authorization: `Bearer token-load${exec.vu.idInTest}` } };
  const item = exec.vu.iterationInInstance + 1;
  if (http.put(`${BASE}/cart/${item}`, null, params).status === 200) {
    saved(http.get(`${BASE}/cart`, params).json("item") === item);
  }
  sleep(0.2);
}

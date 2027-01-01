// SPDX-License-Identifier: AGPL-3.0-only

import { useEffect, useState } from "react";

const parse = () => {
  const [path, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  return { hash: location.hash, path: path.split("/").filter(Boolean), query: new URLSearchParams(query) };
};

/** Đường dẫn sau dấu # để không cần máy chủ định tuyến. */
export function useRoute() {
  const [route, setRoute] = useState(parse);
  useEffect(() => {
    const onHash = () => (setRoute(parse()), window.scrollTo(0, 0));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  return route;
}

export const go = (to: string) => (location.hash = to);

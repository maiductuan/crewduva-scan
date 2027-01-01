// SPDX-License-Identifier: AGPL-3.0-only

// @ts-expect-error gói không kèm kiểu
import SwaggerUI from "swagger-ui-dist/swagger-ui-es-bundle.js";
import "swagger-ui-dist/swagger-ui.css";

SwaggerUI({
  url: "/openapi.json",
  dom_id: "#swagger",
  // Không gửi đặc tả tới dịch vụ kiểm tra bên ngoài.
  validatorUrl: null,
  // Máy chủ đòi header này ở mọi yêu cầu thay đổi dữ liệu.
  requestInterceptor: (req: { headers: Record<string, string> }) => {
    req.headers["X-Crewduva"] = "1";
    return req;
  },
});

/** A 端专用 API 客户端（前缀 `/root/api/v1`）。 */
import { ApiClient } from '@truesight/shared';

export const platformApi = new ApiClient({ baseUrl: '/root/api/v1' });

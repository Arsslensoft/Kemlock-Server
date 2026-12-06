import { api } from '@/app/services';
import { createReportsApi } from '@/api/reports';

/** The report routes of this server. */
export const reportsApi = createReportsApi(api);

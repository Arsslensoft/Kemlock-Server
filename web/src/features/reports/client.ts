import { api } from '@/app/services';
import { createReportsApi } from '@/api/reports';
import { createSpaceReportsApi } from '@/api/spaceReports';

/** The report routes of this server. */
export const reportsApi = createReportsApi(api);

/** The space report routes: change-password requests and the sealed report data of a space. */
export const spaceReportsApi = createSpaceReportsApi(api);

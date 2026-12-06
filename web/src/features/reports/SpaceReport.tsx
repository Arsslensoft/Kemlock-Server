// The Space report route: `/spaces/$spaceId/report`. See useSpaceReport.ts for what it reads and
// SpaceReportView.tsx for how it looks.
import { useParams } from '@tanstack/react-router';
import { SpaceReportView } from './SpaceReportView';
import { useSpaceReport } from './useSpaceReport';

export default function SpaceReport() {
  const { spaceId = '' } = useParams({ strict: false }) as { spaceId?: string };
  const page = useSpaceReport(spaceId);
  return <SpaceReportView page={page} spaceId={spaceId} />;
}

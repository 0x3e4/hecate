import { Navigate, createBrowserRouter } from "react-router-dom";

import { AppLayout } from "./ui/AppLayout";
import { DashboardPage } from "./views/DashboardPage";
import { VulnerabilityDetailPage } from "./views/VulnerabilityDetailPage";
import { AuditLogPage } from "./views/AuditLogPage";
import { VulnerabilityListPage } from "./views/VulnerabilityListPage";
import { QueryBuilderPage } from "./views/QueryBuilderPage";
import { AIAnalysePage } from "./views/AIAnalysePage";
import { StatsPage } from "./views/StatsPage";
import { ChangelogPage } from "./views/ChangelogPage";
import { SystemPage } from "./views/SystemPage";
import { InventoryPage } from "./views/InventoryPage";
import { ServicesPage } from "./views/ServicesPage";
import { FixFirstPage } from "./views/FixFirstPage";
import { ScansPage } from "./views/ScansPage";
import { ScanCheckReportPage } from "./views/ScanCheckReportPage";
import { ScanDetailPage } from "./views/ScanDetailPage";
import { ScanTargetDetailPage } from "./views/ScanTargetDetailPage";
import { CertPage } from "./views/CertPage";
import { MalwareFeedPage } from "./views/MalwareFeedPage";
import { CiCdInfoPage } from "./views/CiCdInfoPage";
import { ApiInfoPage } from "./views/ApiInfoPage";
import { McpInfoPage } from "./views/McpInfoPage";
import { SupportPage } from "./views/SupportPage";
import { NotFoundPage, RouteErrorPage } from "./views/ErrorPages";

export const router = createBrowserRouter([
  {
    path: "/",
    element: <AppLayout />,
    // The shell itself failing: no sidebar to fall back on, so the page stands alone.
    errorElement: <RouteErrorPage />,
    children: [
      {
        // A page that crashes renders this inside the shell; the sidebar keeps working.
        errorElement: <RouteErrorPage />,
        children: [
      { index: true, element: <DashboardPage /> },
      { path: "vulnerabilities", element: <VulnerabilityListPage /> },
      { path: "vulnerability/:vulnId", element: <VulnerabilityDetailPage /> },
      { path: "vulnerability", element: <Navigate to="/vulnerabilities" replace /> },
      { path: "query-builder", element: <QueryBuilderPage /> },
      { path: "ai-analyse", element: <AIAnalysePage /> },
      { path: "inventory", element: <InventoryPage /> },
      { path: "services", element: <ServicesPage /> },
      { path: "fix-first", element: <FixFirstPage /> },
      { path: "scans", element: <ScansPage /> },
      // Splat, not :targetId — target ids are URLs with literal slashes, so
      // pasted un-encoded/scheme-less forms must match across segments.
      { path: "scans/targets/*", element: <ScanTargetDetailPage /> },
      // A check: a scan without a target, shown as a report (before scans/:scanId).
      { path: "scans/check/:scanId", element: <ScanCheckReportPage /> },
      { path: "scans/:scanId", element: <ScanDetailPage /> },
      { path: "malware-feed", element: <MalwareFeedPage /> },
      { path: "advisories", element: <CertPage /> },
      { path: "cert", element: <Navigate to="/advisories" replace /> },
      { path: "blocklist", element: <Navigate to="/malware-feed" replace /> },
      { path: "audit", element: <AuditLogPage /> },
      { path: "stats", element: <StatsPage /> },
      { path: "changelog", element: <ChangelogPage /> },
      { path: "system", element: <SystemPage /> },
      { path: "info/cicd", element: <CiCdInfoPage /> },
      { path: "info/api", element: <ApiInfoPage /> },
      { path: "info/mcp", element: <McpInfoPage /> },
      { path: "support", element: <SupportPage /> },
      { path: "cicd", element: <Navigate to="/info/cicd" replace /> },
      { path: "api-docs", element: <Navigate to="/info/api" replace /> },
      { path: "mcp-info", element: <Navigate to="/info/mcp" replace /> },
      { path: "*", element: <NotFoundPage /> }
        ]
      }
    ]
  }
]);

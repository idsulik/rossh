import { Layout } from "./components/Layout";
import { PromptDialog } from "./components/PromptDialog";
import { ToastProvider } from "./components/Toasts";
import { DataProvider } from "./lib/data";
import { RouterProvider, useRouter } from "./lib/router";
import { Audit } from "./pages/Audit";
import { History } from "./pages/History";
import { Hosts } from "./pages/Hosts";
import { Overview } from "./pages/Overview";
import { GrantWizard } from "./pages/GrantWizard";
import { RotateWizard } from "./pages/RotateWizard";
import { Settings } from "./pages/Settings";

function Screen() {
  const { route } = useRouter();
  switch (route.page) {
    case "rotate":
      return <RotateWizard key={`${route.keyPath ?? ""}|${route.hostId ?? ""}`} keyPath={route.keyPath} hostId={route.hostId} />;
    case "grant":
      return <GrantWizard key={route.hostId ?? ""} hostId={route.hostId} />;
    case "audit":
      return <Audit />;
    case "history":
      return <History key={route.jobId ?? ""} jobId={route.jobId} />;
    case "hosts":
      return <Hosts />;
    case "settings":
      return <Settings />;
    default:
      return <Overview />;
  }
}

function App() {
  return (
    <RouterProvider>
      <DataProvider>
        <ToastProvider>
          <Layout>
            <Screen />
          </Layout>
          <PromptDialog />
        </ToastProvider>
      </DataProvider>
    </RouterProvider>
  );
}

export default App;

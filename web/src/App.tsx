import { useCallback, useEffect, useState } from 'react';
import type { ContributorProfile, MarketplaceMetaResponse } from '../../shared/contracts';
import { marketplaceApi } from './api/client';
import { AdminPage } from './pages/AdminPage';
import { CatalogPage } from './pages/CatalogPage';
import { ContributorProfilePage } from './pages/ContributorProfilePage';
import { DashboardPage } from './pages/DashboardPage';
import { ExtensionDetailPage } from './pages/ExtensionDetailPage';
import { useMarketplaceRoute } from './router/useMarketplaceRoute';
import { MarketplaceShell } from './templates/MarketplaceShell';

export function App() {
  const { route, navigate } = useMarketplaceRoute();
  const [meta, setMeta] = useState<MarketplaceMetaResponse | null>(null);
  const [contributor, setContributor] = useState<ContributorProfile | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);

  useEffect(() => {
    void marketplaceApi.getMeta().then(setMeta).catch(() => {});
    void marketplaceApi
      .getAuthMe()
      .then((auth) => {
        setContributor(auth.contributor);
        setCsrfToken(auth.csrf_token);
      })
      .catch(() => {});
  }, []);

  const handleLogout = useCallback(() => {
    void marketplaceApi
      .logout(csrfToken)
      .catch(() => {})
      .finally(() => {
        setContributor(null);
        setCsrfToken(null);
        navigate('/marketplace');
      });
  }, [csrfToken, navigate]);

  return (
    <MarketplaceShell
      route={route}
      meta={meta}
      contributor={contributor}
      onNavigate={navigate}
      onLogout={handleLogout}
    >
      {route.kind === 'catalog' && <CatalogPage meta={meta} onNavigate={navigate} />}
      {route.kind === 'extension' && (
        <ExtensionDetailPage slug={route.slug} onNavigate={navigate} />
      )}
      {route.kind === 'contributor' && (
        <ContributorProfilePage handle={route.handle} onNavigate={navigate} />
      )}
      {route.kind === 'dashboard' && (
        <DashboardPage
          meta={meta}
          contributor={contributor}
          csrfToken={csrfToken}
          onContributorUpdated={setContributor}
          onNavigate={navigate}
        />
      )}
      {route.kind === 'admin' && (
        <AdminPage contributor={contributor} csrfToken={csrfToken} onNavigate={navigate} />
      )}
    </MarketplaceShell>
  );
}

import { useCallback, useEffect, useState } from 'react';

export type MarketplaceRoute =
  | { readonly kind: 'catalog' }
  | { readonly kind: 'extension'; readonly slug: string }
  | { readonly kind: 'contributor'; readonly handle: string }
  | { readonly kind: 'dashboard' }
  | { readonly kind: 'admin' };

export function parseMarketplaceRoute(pathname: string): MarketplaceRoute {
  const clean = pathname.replace(/\/+$/, '') || '/marketplace';
  const rel = clean === '/marketplace'
    ? '/'
    : clean.startsWith('/marketplace/')
      ? clean.slice('/marketplace'.length)
      : clean;

  if (rel === '/dashboard') return { kind: 'dashboard' };
  if (rel === '/admin') return { kind: 'admin' };

  const extMatch = /^\/extensions\/([^/]+)(?:\/.*)?$/.exec(rel);
  if (extMatch && extMatch[1]) {
    return { kind: 'extension', slug: decodeURIComponent(extMatch[1]) };
  }

  const contribMatch = /^\/contributors\/([^/]+)$/.exec(rel);
  if (contribMatch && contribMatch[1]) {
    return { kind: 'contributor', handle: decodeURIComponent(contribMatch[1]) };
  }

  return { kind: 'catalog' };
}

export function useMarketplaceRoute(): {
  route: MarketplaceRoute;
  pathname: string;
  navigate: (href: string) => void;
} {
  const [pathname, setPathname] = useState<string>(() =>
    typeof window !== 'undefined' ? window.location.pathname : '/marketplace',
  );

  useEffect(() => {
    const onPop = () => setPathname(window.location.pathname);
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((href: string) => {
    if (/^https?:\/\//i.test(href) || !href.startsWith('/marketplace')) {
      window.location.assign(href);
      return;
    }
    if (href !== window.location.pathname) {
      window.history.pushState(null, '', href);
      setPathname(href);
      window.scrollTo({ top: 0, behavior: 'auto' });
    }
  }, []);

  return {
    route: parseMarketplaceRoute(pathname),
    pathname,
    navigate,
  };
}

const routeScrollPositions = new Map();
const MAX_SAVED_ROUTES = 100;

export function restoreRouteScrollPosition(element, historyKey, defaultScrollTop = 0) {
  if (!element || !historyKey) return;
  element.scrollTop = routeScrollPositions.get(historyKey) ?? defaultScrollTop;
}

export function saveRouteScrollPosition(element, historyKey) {
  if (!element || !historyKey) return;
  routeScrollPositions.delete(historyKey);
  routeScrollPositions.set(historyKey, element.scrollTop);
  while (routeScrollPositions.size > MAX_SAVED_ROUTES) {
    routeScrollPositions.delete(routeScrollPositions.keys().next().value);
  }
}

export function clearSavedRouteScrollPositions() {
  routeScrollPositions.clear();
}

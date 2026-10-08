import { setFakeWindow, setFakeOnline, isOffline, isOnline, connectionState } from "./connectivity";
setFakeWindow({ navigator: { onLine: true }, addEventListener: () => {}, removeEventListener: () => {} });
setFakeOnline(false);
console.log("after false:", JSON.stringify(connectionState()));
setFakeOnline(true);
console.log("after true:", JSON.stringify(connectionState()));
console.log("isOffline:", isOffline(), "isOnline:", isOnline());

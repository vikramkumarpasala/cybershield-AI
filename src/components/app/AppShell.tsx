import { Button } from "@/components/ui/button";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { RiskBadge } from "@/components/app/RiskBadge";
import { useAuth } from "@/hooks/use-auth";
import { api } from "@/convex/_generated/api";
import { useQuery } from "@/lib/convex-client";
import { cn } from "@/lib/utils";
import {
  Bell,
  GraduationCap,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  MessageSquareWarning,
  MessageSquareText,
  Radar,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  User,
  X,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { toast } from "sonner";

const NAV_ITEMS = [
  { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { to: "/scan/url", label: "URL Scanner", icon: ScanSearch },
  { to: "/scan/message", label: "Message Scanner", icon: MessageSquareWarning },
  { to: "/assistant", label: "AI Assistant", icon: ShieldAlert },
  { to: "/monitor", label: "Threat Monitor", icon: Radar },
  { to: "/security", label: "Security Center", icon: GraduationCap },
  { to: "/history", label: "Scan History", icon: History },
] as const;

function truncate(s: string, n = 52) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

function timeAgo(ts: number, now: number) {
  const s = Math.max(0, Math.floor((now - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

/** Shared authenticated shell: dark sidebar, top navbar, responsive drawer. */
export function AppShell({ children }: { children: React.ReactNode }) {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [open, setOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);

  // Notifications: high/medium scans from the live workspace feed (reactive).
  const myScans = useQuery(api.scans.listMine, { limit: 200 });
  const risky = useMemo(() => {
    const list = myScans ?? [];
    const base = list.filter((s) => s.level === "HIGH" || s.level === "MEDIUM");
    return base.length >= 8 ? base.slice(0, 8) : base;
  }, [myScans]);
  const highCount = useMemo(
    () => (myScans ?? []).filter((s) => s.level === "HIGH").length,
    [myScans],
  );

  const now = Date.now();

  async function handleSignOut() {
    await signOut();
    navigate("/");
  }

  const displayName = user?.name ?? user?.email ?? "Operator";
  const initials = displayName
    .split(/[\s@.]+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() ?? "")
    .join("");

  const nav = (
    <>
      <div className="flex h-16 items-center gap-2.5 border-b border-sidebar-border px-5">
        <div className="flex size-9 items-center justify-center rounded-xl bg-primary shadow-soft">
          <ShieldCheck className="size-5 text-primary-foreground" />
        </div>
        <div>
          <div className="text-sm font-semibold tracking-tight">CyberShield AI</div>
          <div className="text-[11px] text-muted-foreground">Phishing Defense</div>
        </div>
        <button
          className="ml-auto rounded-lg p-1.5 text-muted-foreground hover:bg-sidebar-accent lg:hidden"
          onClick={() => setOpen(false)}
        >
          <X className="size-4" />
        </button>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-4">
        {NAV_ITEMS.map((item) => {
          const active = location.pathname === item.to;
          return (
            <Link
              key={item.to}
              to={item.to}
              onClick={() => setOpen(false)}
              className={cn(
                "flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors",
                active
                  ? "bg-primary text-primary-foreground shadow-soft"
                  : "text-sidebar-foreground/70 hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
              )}
            >
              <item.icon className="size-4" />
              {item.label}
            </Link>
          );
        })}
      </nav>

      <div className="border-t border-sidebar-border p-3">
        <div className="rounded-xl bg-scan p-3.5">
          <div className="flex items-center gap-2 text-xs font-medium">
            <span className="relative flex size-1.5">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-ok/60" />
              <span className="relative inline-flex size-1.5 rounded-full bg-ok" />
            </span>
            Engine online
          </div>
          <p className="mt-1 text-[11px] leading-4 text-muted-foreground">
            Heuristic phishing engine v1 · live analysis.
          </p>
        </div>
        <Button
          variant="ghost"
          onClick={handleSignOut}
          className="mt-2 w-full justify-start gap-3 rounded-xl px-3 text-sm font-medium text-muted-foreground hover:text-foreground"
        >
          <LogOut className="size-4" /> Sign out
        </Button>
      </div>
    </>
  );

  return (
    <div className="min-h-screen bg-background">
      {/* desktop sidebar */}
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-64 flex-col border-r border-sidebar-border bg-sidebar lg:flex">
        {nav}
      </aside>

      {/* mobile drawer */}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-sidebar-border bg-sidebar transition-transform duration-200 lg:hidden",
          open ? "translate-x-0" : "-translate-x-full",
        )}
      >
        {nav}
      </aside>
      {open && (
        <div
          className="fixed inset-0 z-30 bg-foreground/40 backdrop-blur-sm lg:hidden"
          onClick={() => setOpen(false)}
        />
      )}

      {/* main column */}
      <div className="lg:pl-64">
        <header className="sticky top-0 z-20 border-b border-border bg-card/80 backdrop-blur">
          <div className="flex h-16 items-center gap-3 px-4 sm:px-6">
            <button
              className="rounded-lg p-2 text-muted-foreground hover:bg-accent lg:hidden"
              onClick={() => setOpen(true)}
            >
              <Menu className="size-5" />
            </button>

            <Link
              to="/dashboard"
              className="text-sm font-semibold tracking-tight lg:hidden"
            >
              CyberShield AI
            </Link>

            <div className="ml-auto flex items-center gap-2">
              {/* + New scan */}
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button className="hidden h-9 rounded-xl border border-primary/30 bg-primary/10 px-3 text-xs font-semibold text-primary shadow-none hover:bg-primary/15 sm:inline-flex cursor-pointer">
                    <Link2 className="size-3.5" /> + New scan
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-56 rounded-xl border-border">
                  <DropdownMenuLabel className="text-xs text-muted-foreground">
                    Start a new scan
                  </DropdownMenuLabel>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    className="rounded-lg cursor-pointer"
                    onClick={() => navigate("/scan/url")}
                  >
                    <Link2 className="size-4 text-primary" /> Scan a URL
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    className="rounded-lg cursor-pointer"
                    onClick={() => navigate("/scan/message")}
                  >
                    <MessageSquareText className="size-4 text-warn" /> Scan a message
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    className="rounded-lg cursor-pointer"
                    onClick={() => navigate("/assistant")}
                  >
                    <ShieldAlert className="size-4 text-ok" /> Ask the AI Assistant
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>

              {/* mobile new-scan shortcut */}
              <Button
                asChild
                size="icon"
                className="size-9 rounded-xl bg-primary/10 text-primary shadow-none hover:bg-primary/15 sm:hidden cursor-pointer"
              >
                <Link to="/scan/url" aria-label="New scan">
                  <Link2 className="size-4" />
                </Link>
              </Button>

              {/* Notifications */}
              <Popover open={notifOpen} onOpenChange={setNotifOpen}>
                <PopoverTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="relative size-9 rounded-xl cursor-pointer"
                    aria-label={`Notifications${risky.length > 0 ? ` (${risky.length})` : ""}`}
                  >
                    <Bell className="size-4 text-muted-foreground" />
                    {risky.length > 0 && (
                      <span className="absolute right-1.5 top-1.5 flex size-4 items-center justify-center rounded-full bg-crit text-[9px] font-bold text-white">
                        {risky.length > 9 ? "9+" : risky.length}
                      </span>
                    )}
                  </Button>
                </PopoverTrigger>
                <PopoverContent align="end" className="w-80 rounded-xl border-border p-0">
                  <div className="flex items-center justify-between border-b border-border px-4 py-3">
                    <p className="text-sm font-semibold">Notifications</p>
                    {risky.length > 0 && (
                      <span className="rounded-full bg-crit/10 px-2 py-0.5 text-[10px] font-semibold text-crit">
                        {risky.length} risky
                      </span>
                    )}
                  </div>
                  <div className="max-h-80 overflow-y-auto p-2">
                    {risky.length === 0 ? (
                      <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
                        <ShieldCheck className="size-7 text-ok" />
                        <p className="text-sm font-medium">All clear</p>
                        <p className="text-xs text-muted-foreground">
                          No high or medium risk findings yet.
                        </p>
                      </div>
                    ) : (
                      <div className="space-y-1">
                        {risky.map((s) => (
                          <button
                            key={s._id}
                            type="button"
                            onClick={() => {
                              setNotifOpen(false);
                              navigate("/history");
                            }}
                            className="flex w-full items-start gap-3 rounded-xl p-2.5 text-left transition-colors hover:bg-accent/50 cursor-pointer"
                          >
                            <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg bg-scan">
                              {s.type === "url" ? (
                                <Link2 className="size-4 text-primary" />
                              ) : (
                                <MessageSquareWarning className="size-4 text-warn" />
                              )}
                            </div>
                            <div className="min-w-0 flex-1">
                              <p className="truncate text-xs font-medium">{truncate(s.input)}</p>
                              <p className="mt-0.5 text-[11px] text-muted-foreground">
                                {s.level === "HIGH" ? "High risk" : "Medium risk"} ·{" "}
                                {timeAgo(s.ts, now)}
                              </p>
                            </div>
                            <RiskBadge level={s.level} size="sm" />
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="border-t border-border p-2">
                    <Button
                      variant="ghost"
                      size="sm"
                      className="w-full justify-center rounded-lg text-xs"
                      onClick={() => {
                        setNotifOpen(false);
                        navigate("/history");
                      }}
                    >
                      View full history
                    </Button>
                  </div>
                </PopoverContent>
              </Popover>

              {/* Profile menu */}
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <button
                    className="rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring/50 cursor-pointer"
                    aria-label="Open profile menu"
                  >
                    <Avatar className="size-9 border shadow-soft">
                      <AvatarFallback className="bg-primary text-xs font-semibold text-primary-foreground">
                        {initials}
                      </AvatarFallback>
                    </Avatar>
                  </button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-64 rounded-xl border-border">
                  <DropdownMenuLabel className="font-normal">
                    <div className="flex items-center gap-3">
                      <Avatar className="size-10 border">
                        <AvatarFallback className="bg-primary text-sm font-semibold text-primary-foreground">
                          {initials}
                        </AvatarFallback>
                      </Avatar>
                      <div className="min-w-0">
                        <p className="truncate text-sm font-semibold">
                          {user?.name ?? (user?.isAnonymous ? "Guest operator" : "Operator")}
                        </p>
                        <p className="truncate text-xs text-muted-foreground">
                          {user?.email ?? (user?.isAnonymous ? "Anonymous session" : "—")}
                        </p>
                      </div>
                    </div>
                  </DropdownMenuLabel>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    className="rounded-lg cursor-pointer"
                    onClick={() => navigate("/history")}
                  >
                    <User className="size-4" /> My scan history
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    className="rounded-lg cursor-pointer"
                    onClick={() => {
                      const identity = user?.email ?? (user?.isAnonymous ? "guest session" : "operator");
                      toast.success(`Signed in as ${identity}`, {
                        description: user?.isAnonymous
                          ? "Guest mode — scans are saved to this browser session only."
                          : "All scans are saved to your account.",
                      });
                    }}
                  >
                    <ShieldCheck className="size-4" /> Account status
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    variant="destructive"
                    className="rounded-lg cursor-pointer"
                    onClick={() => void handleSignOut()}
                  >
                    <LogOut className="size-4" /> Sign out
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          </div>
        </header>

        <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">{children}</main>
      </div>
    </div>
  );
}

/** Standard page heading used across authed pages. */
export function PageHeading({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted-foreground">{subtitle}</p>}
      </div>
      {children}
    </div>
  );
}

export { Separator };

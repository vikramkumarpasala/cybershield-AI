import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { useAuth } from "@/hooks/use-auth";
import { cn } from "@/lib/utils";
import {
  Bell,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  MessageSquareWarning,
  ScanSearch,
  ShieldCheck,
  ShieldAlert,
  X,
} from "lucide-react";
import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router";

const NAV_ITEMS = [
  { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { to: "/scan/url", label: "URL Scanner", icon: ScanSearch },
  { to: "/scan/message", label: "Message Scanner", icon: MessageSquareWarning },
  { to: "/assistant", label: "AI Assistant", icon: ShieldAlert },
  { to: "/history", label: "Scan History", icon: History },
] as const;

/** Shared authenticated shell: dark sidebar, top navbar, responsive drawer. */
export function AppShell({ children }: { children: React.ReactNode }) {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [open, setOpen] = useState(false);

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

            <Link to="/dashboard" className="text-sm font-semibold tracking-tight lg:hidden">
              CyberShield AI
            </Link>

            <div className="ml-auto flex items-center gap-2">
              <Link
                to="/scan/url"
                className="hidden rounded-xl border border-primary/30 bg-primary/10 px-3 py-1.5 text-xs font-semibold text-primary transition-colors hover:bg-primary/15 sm:block"
              >
                + New scan
              </Link>
              <Button variant="ghost" size="icon" className="relative size-9 rounded-xl cursor-pointer">
                <Bell className="size-4 text-muted-foreground" />
              </Button>
              <Avatar className="size-9 border shadow-soft">
                <AvatarFallback className="bg-primary text-xs font-semibold text-primary-foreground">
                  {initials}
                </AvatarFallback>
              </Avatar>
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

export { Input };

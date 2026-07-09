import { FileClock, Gauge, LogOut, ScrollText, ShieldCheck, Upload } from "lucide-react";
import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";

import { useAuth } from "../auth";

const links = [
  { to: "/", label: "Dashboard", icon: Gauge },
  { to: "/upload", label: "Upload PDF", icon: Upload },
  { to: "/history", label: "Upload history", icon: FileClock },
  { to: "/audit", label: "Audit log", icon: ScrollText },
];

export function Layout({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  return (
    <div className="min-h-screen bg-slate-50 text-slate-950">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="rounded-lg bg-slate-900 p-2 text-white">
              <ShieldCheck aria-hidden size={22} />
            </div>
            <div>
              <p className="font-semibold tracking-tight">PDFSentry</p>
              <p className="text-xs text-slate-500">Defensive document analysis</p>
            </div>
          </div>
          <div className="flex items-center gap-4 text-sm">
            <span className="hidden text-slate-600 sm:block">{user?.email}</span>
            <button className="secondary-button" onClick={logout} type="button">
              <LogOut aria-hidden size={16} /> Sign out
            </button>
          </div>
        </div>
      </header>
      <div className="mx-auto grid max-w-7xl gap-8 px-5 py-8 md:grid-cols-[220px_1fr]">
        <nav aria-label="Primary" className="flex gap-2 overflow-auto md:flex-col">
          {links.map(({ to, label, icon: Icon }) => (
            <NavLink
              className={({ isActive }) =>
                `flex shrink-0 items-center gap-2 rounded-lg px-3 py-2.5 text-sm font-medium ${
                  isActive
                    ? "bg-slate-900 text-white"
                    : "text-slate-600 hover:bg-slate-200 hover:text-slate-950"
                }`
              }
              end={to === "/"}
              key={to}
              to={to}
            >
              <Icon aria-hidden size={17} />
              {label}
            </NavLink>
          ))}
        </nav>
        <main>{children}</main>
      </div>
    </div>
  );
}


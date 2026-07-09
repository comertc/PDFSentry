import { ShieldCheck } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";

import { ApiError } from "../api";
import { useAuth } from "../auth";

export function AuthPage({ register = false }: { register?: boolean }) {
  const { token, authenticate } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  if (token) return <Navigate replace to="/" />;

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    if (register && password !== confirmation) {
      setError("Passwords do not match.");
      return;
    }
    setSubmitting(true);
    try {
      await authenticate(email, password, register);
      navigate("/");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="grid min-h-screen place-items-center bg-slate-950 px-5 py-10">
      <div className="w-full max-w-md rounded-2xl bg-white p-8 shadow-2xl">
        <div className="mb-8 flex items-center gap-3">
          <div className="rounded-lg bg-slate-900 p-2 text-white"><ShieldCheck aria-hidden /></div>
          <div>
            <h1 className="text-xl font-semibold">PDFSentry</h1>
            <p className="text-sm text-slate-500">Defensive PDF analysis</p>
          </div>
        </div>
        <h2 className="text-2xl font-semibold">{register ? "Create account" : "Sign in"}</h2>
        <p className="mt-2 text-sm text-slate-600">
          Uploaded files are quarantined before analysis and are never shown inline.
        </p>
        <form className="mt-7 space-y-5" onSubmit={submit}>
          <label className="field-label">
            Email
            <input
              autoComplete="email"
              className="text-input"
              onChange={(event) => setEmail(event.target.value)}
              required
              type="email"
              value={email}
            />
          </label>
          <label className="field-label">
            Password
            <input
              autoComplete={register ? "new-password" : "current-password"}
              className="text-input"
              minLength={register ? 12 : 1}
              onChange={(event) => setPassword(event.target.value)}
              required
              type="password"
              value={password}
            />
          </label>
          {register && (
            <label className="field-label">
              Confirm password
              <input
                autoComplete="new-password"
                className="text-input"
                onChange={(event) => setConfirmation(event.target.value)}
                required
                type="password"
                value={confirmation}
              />
            </label>
          )}
          {error && <p className="rounded-lg bg-red-50 p-3 text-sm text-red-800" role="alert">{error}</p>}
          <button className="primary-button w-full justify-center" disabled={submitting}>
            {submitting ? "Please wait…" : register ? "Register" : "Sign in"}
          </button>
        </form>
        <p className="mt-6 text-center text-sm text-slate-600">
          {register ? "Already registered?" : "Need an account?"}{" "}
          <Link className="font-semibold text-blue-700" to={register ? "/login" : "/register"}>
            {register ? "Sign in" : "Register"}
          </Link>
        </p>
      </div>
    </main>
  );
}


import { createClient } from "@supabase/supabase-js";

const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL!;
// Accept either NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY (current) or
// NEXT_PUBLIC_SUPABASE_PUBLISHABLE_DEFAULT_KEY (legacy) so existing
// Netlify / .env configs keep working while we migrate naming.
const supabaseKey =
  process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY ||
  process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_DEFAULT_KEY!;

export const supabase = createClient(supabaseUrl, supabaseKey);

// Guests get an anonymous session so the database can tell which rooms
// they belong to. Returns the current user id, or null if sign-in failed.
let sessionChecked = false;
let pendingGuest: Promise<string | null> | null = null;
export async function ensureUserId(): Promise<string | null> {
  const { data: { session } } = await supabase.auth.getSession();
  if (session) {
    if (sessionChecked) return session.user.id;
    // A saved session can outlive its user (e.g. old guests get cleaned up).
    // Ask the server once per page load, and start over if the user is gone.
    const { error } = await supabase.auth.getUser();
    if (error?.code !== "user_not_found") {
      if (!error) sessionChecked = true;
      return session.user.id;
    }
    await supabase.auth.signOut({ scope: "local" });
  }
  sessionChecked = true;
  pendingGuest ??= supabase.auth.signInAnonymously()
    .then(({ data, error }) => {
      if (error) console.error("guest sign-in failed", error);
      return data.user?.id ?? null;
    })
    .finally(() => { pendingGuest = null; });
  return pendingGuest;
}

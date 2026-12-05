ACCESS — VERCEL-NATIVE BUILD
============================

This version removes the Claude artifact runtime. The app now uses:
- Vercel Functions for the API
- Vercel Blob Private Storage for persistent app data
- Server-side admin authentication with HttpOnly cookies
- The existing Access dashboard UI and features (sessions, approval decisions,
  pages, share links, workflows, directives, and event history)

DEPLOY TO VERCEL
----------------
1. Extract the ZIP, then upload the CONTENTS of the Access_Vercel_Native folder
   to the root of a GitHub repository (keep api/, package.json, and index.html
   together; do not upload only index.html).
2. In Vercel, import the GitHub repository as a new project.
3. Framework preset: Other. Build command: leave empty. Output directory: .
4. Before using the dashboard, open the Vercel project → Storage → Create Storage
   → Blob. Choose PRIVATE access and connect the store to this project.
   Vercel supplies the Blob connection to the deployed Function.
5. Open Project → Settings → Environment Variables. Add:

      ACCESS_SETUP_KEY = a long random one-time setup phrase

   Use a unique value (at least 32 random characters). Add it to Production and
   Preview if you plan to use both. Do not put this value in index.html or commit
   it to GitHub. Redeploy after adding it.
6. Visit your deployed URL and open #admin (for example https://your-project.vercel.app/#admin).
   The first-time setup screen asks for the setup key, an admin username, and a
   password (minimum 12 characters). The setup key is only needed once. The
   app stores a salted password hash in private storage; it does not store the
   plain-text password.
7. After setup, sign in with the username and password you created. Keep the
   setup key private. If you lose the admin password, you will need to reset the
   private Blob data / app setup deliberately rather than editing the HTML.

LOCAL DEVELOPMENT
-----------------
1. Install Node.js 20 or newer.
2. Open this folder in a terminal and run:

      npm install
      npx vercel login
      npx vercel link
      npm run dev

3. For local first-time admin setup, add ACCESS_SETUP_KEY to a .env.local file
   in this folder before running `npm run dev`. The local API stores test data
   in /tmp/access-vercel-state.json; local test data is separate from the
   deployed Vercel Blob data.

IMPORTANT NOTES
---------------
- The Vercel Blob store must be PRIVATE, not public. The API checks admin access
  on the server before allowing dashboard writes or reading private page HTML.
- The visitor's own session and access decision are scoped to its session cookie.
- Visitor status updates are polled every 3.5 seconds rather than using a
  persistent realtime socket.
- This is a lightweight single-state-file store intended for a small private
  access panel. It is not a high-write database; simultaneous writes from many
  admins/visitors can contend. For heavy traffic or strict transactional writes,
  use a database integration from Vercel Marketplace.
- Vercel's filesystem is not persistent. Do not deploy this app without the
  connected Private Blob store.

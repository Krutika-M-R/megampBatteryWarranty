# Megamp Industries — Battery Warranty Claims

Responsive claims dashboard that opens directly into an interactive demo using 15 fictional claims. A separate PostgreSQL-backed REST API remains authenticated and enforces roles and workflow rules.

## Technologies

- HTML5, CSS3, and vanilla JavaScript
- Node.js 20+, Express, and PostgreSQL
- HttpOnly, SameSite session cookie; bcrypt password hashes; rate-limited sign-in

## Open the dashboard

Open `index.html` directly in a modern browser, or run `npm start` and visit `http://localhost:3000`. Without backend environment variables, `npm start` launches a demo-only web server and requires no database setup. The dashboard opens without a sign-in screen and uses 15 embedded fictional claims. Updates stay in page memory and reset on refresh; the dashboard does not read or modify database claims.

## Run the persistent service locally

Prerequisites: Node.js 20+ and a PostgreSQL database.

1. In PowerShell, enter the project folder and install dependencies:

   ```powershell
   cd C:\Users\Kavya\Desktop\Megamp\megamp-warranty-dashboard
   npm install
   ```

2. Create a PostgreSQL database named `megamp_warranty`, copy the environment template, and edit `.env` with your local database URL and a unique JWT secret of at least 32 characters:

   ```powershell
   Copy-Item .env.example .env
   ```

3. Set the one-time bootstrap Admin email, name, and password in `.env`. Use a password with at least 14 characters. Then initialize the database and create the first Admin:

   ```powershell
   npm run db:migrate
   npm run db:bootstrap
   ```

4. With `DATABASE_URL` and `JWT_SECRET` configured, start the database-backed service and open `http://localhost:3000`:

   ```powershell
   npm start
   ```

5. The dashboard opens directly in demo mode. The PostgreSQL API remains protected and is not connected to the public demo interface. The bootstrap command is one-time; remove its bootstrap password from `.env` after account creation. Optionally run `npm run db:seed` to populate the database with 15 fictional sample claims for authenticated API use; if an active Inspector exists, the sample claims are assigned to that Inspector.

Run the automated workflow and validation tests with:

```powershell
npm test
```

## Roles and workflow

- **Admin:** view all claims, assign Inspectors, move eligible claims through the workflow, approve/reject Inspection claims, and create/deactivate user accounts.
- **Inspector:** view assigned claims, start inspection, and submit findings for Inspection claims. Only an Admin makes the final approve/reject decision.
- **Staff:** register claims and view claims they created.

Allowed status transitions are `New → Inspection → Approved` or `Rejected`. Every status change, inspection result, and assignment is written to `ClaimStatusHistory`. Server-side authorization is authoritative; hiding a UI control does not grant or deny access.

## REST API

- `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`
- `GET /api/claims` (role-scoped; supports `q`, `status`, `page`, and `limit`)
- `POST /api/claims` (Admin/Staff)
- `PATCH /api/claims/:claimId/status` (authorized workflow transitions)
- `POST /api/claims/:claimId/inspection` (assigned Inspector)
- `PATCH /api/claims/:claimId/assignee` (Admin)
- `GET /api/claims/:claimId/history` (role-scoped)
- `GET /api/users`, `POST /api/users`, `PATCH /api/users/:userId/active` (Admin)
- `GET /api/health`

## Deploy on Render

### Login-free demo dashboard

The current dashboard uses embedded fictional claims and does not connect to PostgreSQL, so deploy it as a Render **Static Site**:

1. Push the `megamp-warranty-dashboard` folder to a GitHub repository.
2. In Render, choose **New → Static Site** and connect that repository.
3. If the repository itself is this project, leave **Root Directory** blank and set **Publish Directory** to `.`. If the project is a subfolder, set **Root Directory** to `megamp-warranty-dashboard` and **Publish Directory** to `.`.
4. No build command or environment variables are needed. Create the site and open its `onrender.com` URL after deployment.

The demo works immediately, but claim updates are temporary and reset when the page is refreshed.

### Optional PostgreSQL API

The authenticated API requires a Render **Web Service** and a PostgreSQL database; the public demo interface does not use this API. To deploy it, set the Web Service root directory to `megamp-warranty-dashboard` if needed, build command to `npm install`, and start command to `npm start`. Configure `NODE_ENV=production`, `DATABASE_URL` (the database's internal URL), `PGSSL=true`, and a strong `JWT_SECRET` (generate with `node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"`). For first-time setup, temporarily set `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_NAME`, and `BOOTSTRAP_ADMIN_PASSWORD`; then run `npm run db:migrate` and `npm run db:bootstrap` in the Render Shell. Remove the bootstrap password afterward.

Keep `.env` and all credentials out of Git. Configure database backups and review the selected Render database plan's TLS, network, and backup capabilities before production use.

## Project files

- `index.html` — dashboard, local demo mode, and authenticated server mode.
- `server.js`, `src/`, `db/`, and `scripts/` — REST API, authorization rules, PostgreSQL schema, migrations, bootstrap, and seed tools.
- `proposal.pdf` — one-page backend architecture proposal.
- `notes.txt` — future enhancements, security/testing ideas, and AI-use disclosure.

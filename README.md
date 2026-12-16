# Nana College ID Card Management System

## First setup on one PC

1. Install Node.js **22.13 or newer**.
2. Extract the project to a folder on the office PC.
3. Open PowerShell in that folder and run:
   ```powershell
   node server.js
   ```
4. Open `http://localhost:3000` in a browser on that PC.
5. On first launch, create the administrator account. Use a unique password of at least 12 characters.
6. In **Users & Audit**, create named accounts for Registrars and Read-only staff. Staff can change their own password in **My Account**.

## Access from the school network

The server listens only on this PC by default. Do not expose it to school Wi-Fi with plain HTTP. LAN mode requires a trusted HTTPS certificate for the server's school hostname, issued by the school's IT team or certificate authority. Staff computers must trust that certificate.

After IT provides a PEM certificate and private key, start the server in PowerShell with:

```powershell
$env:HOST = '0.0.0.0'
$env:NCN_TLS_CERT = 'C:\certs\idcards.crt'
$env:NCN_TLS_KEY = 'C:\certs\idcards.key'
node server.js
```

Allow the HTTPS port through Windows Firewall only on the trusted school network. Staff then open `https://<school-server-name>:3000`. If using Google Sheets sync, add that exact HTTPS address to the Google OAuth client's **Authorized JavaScript origins**. Keep the certificate private key and database folder on the server PC.

## Accounts and permissions

- **Administrator:** manage staff accounts, records, card design, backups, and audit history.
- **Registrar:** register and update records, import sheets, and print cards.
- **Read-only:** search, preview, and print cards.

The first administrator is created once through the first-run screen. Passwords are stored as salted hashes. Sign-in sessions expire after 12 hours, and repeated failed sign-in attempts are temporarily blocked.

## Database, migration, and backups

- The shared database is `ncn_id_cards.sqlite` in the project folder. Set `NCN_DATA_DIR` before starting the server to store database files and backups in a separate protected folder.
- Passport photos are stored separately from record details in the same protected SQLite database and are fetched only when a card preview or print needs them. The first start after upgrading automatically separates existing photos and creates a pre-migration backup.
- Restrict the data folder to the server's Windows account and administrators. Enable BitLocker on the server drive because passport photos and student/staff details are stored there.
- If `ncn_database.json` exists from the previous version, the server imports it on first start and saves a copy in `backups`. Keep the old file until you have confirmed the imported records and photos.
- In **Users & Audit**, an administrator can create, download, and restore a database backup. Restoring replaces records and card settings but keeps current user accounts. The server also creates a backup when it shuts down cleanly and retains up to 30 recent backups.
- The server creates one scheduled backup per day while it is running, and another when it shuts down cleanly. Keep the app server running for daily backups and school network access.
- Back up the entire data folder to a separate protected drive on a regular schedule. A backup stored only on the server PC will not protect against disk failure.

## Google Sheets sync

Google sync continues to use the OAuth Client ID and read-only Sheets/Drive access configured in **Google Sheets Sync**. For LAN use, the exact HTTPS server address must be registered as an authorized JavaScript origin. Student rows should include an **Expected Graduation Date** column; card expiry is December of that year.

## ID card details

- Staff cards show `NCNHS/STAFF/<staff ID>` above the QR code. Expiry is four years after the production date.
- Student cards show expiry as December of the year entered for **Expected Graduation Date**. Their QR codes include full name, matric number, accommodation type, and expiry.
- Use **Front Side** and **Back Side** to review either face. The back uses the supplied reference artwork. **Print Front + Back** prints the two faces on separate pages for duplex printing.
- To edit a saved card, open **Records & Printing**, choose **Edit / Preview**, update its fields, and save the changes.
- Set a card to Active, Suspended, Lost, or Replaced. Active cards whose expiry date has passed show as Expired automatically. Filter by status and update selected records in bulk.
- Review CSV, Google Sheets, and pasted imports before saving. The review counts new, updated, duplicate, incomplete, and student rows missing a graduation date. CSV export includes records and photo filenames; CSV does not contain the actual passport image files.
- The record directory shows 50 rows per page. Select up to 500 records for bulk status changes and print selected cards in batches of up to 30.

## Fork this project for another institution

The application source is released under the MIT License. The Nana College logo and school-specific card artwork are not covered by that license and must not be used to represent another institution. The registrar-signed back artwork is intentionally excluded from this public source; when that image is absent, the app draws a neutral back design with a signature line.

To adapt a fork:

1. Replace `public/nana-logo.png` with a logo you have permission to use.
2. Optionally add your own back design as `public/ncn-card-back.png`; keep private signatures and personal records out of public repositories.
3. Update the Nana College names and address in `public/index.html` and this README.
4. Configure your own database folder, HTTPS certificate, and Google OAuth client. Never commit the SQLite database, passport photos, backups, certificates, or OAuth secrets.

The `.gitignore` file excludes databases, backups, certificates, archives, and the Nana College back artwork. The normal project folder can still keep its local card-back image.

## Current deployment boundary

This is the first LAN foundation: shared SQLite storage, sign-in, role enforcement, change history, optimistic conflict handling for concurrent edits, and backup/restore are included. Use one server PC and a trusted HTTPS certificate before inviting multiple staff. The service must remain running for other computers to access it.

The directory display is paged and passport photos are separate, but the current server still sends all record details to each signed-in browser and accepts full-record saves. For many thousands of cards, the next scale upgrade is server-side search/paging and incremental record saves so the app does not need to send the complete directory on each change.

# Parallax

Private by design.

Parallax is a privacy-first messaging and file-sharing application built using the MERN stack and JavaScript, with end-to-end encryption as its primary architectural objective.

## Project Status

Currently under development. The application foundation is established. Authentication, encrypted messaging and encrypted file sharing are not yet implemented.

## V1 Scope

- Minimal username-based authentication
- Optional recovery email
- Exact username discovery
- Real-time private messaging
- End-to-end encrypted direct and group conversations
- Encrypted file sharing
- Persistent encrypted message history
- Device and session management
- Free-tier infrastructure management

## V2 Scope

Private workspaces, departmental channels, organizational roles and secure collaborative communication.

## Technology Stack

- JavaScript (ES Modules)
- React
- Vite
- Node.js
- Express
- MongoDB Atlas
- Mongoose
- npm workspaces
- Oxlint
- Prettier

## Project Structure

- `client/` — React frontend
- `server/` — Express backend
- `shared/` — Shared schemas, constants and contracts
- `docs/` — Architecture and project documentation
- `tests/` — Application and regression tests

## Local Development

Requires Node.js 24 and npm 11.

1. Install dependencies using `npm ci`.
2. Copy `server/.env.example` to `server/.env`.
3. Configure the MongoDB connection string.
4. Run `npm run dev`.

## Development Commands

| Command          | Description                                    |
| ---------------- | ---------------------------------------------- |
| `npm run dev`    | Start frontend and backend                     |
| `npm run build`  | Build the frontend                             |
| `npm run lint`   | Run code quality checks                        |
| `npm run format` | Format project files                           |
| `npm run check`  | Run linting, formatting and build verification |
| `npm run audit`  | Audit dependency vulnerabilities               |

## Security

Parallax is being developed with security-by-design principles. Its encryption protocol, cryptographic lifecycle and threat model must be validated before encrypted messaging is released.

This project is not currently suitable for sensitive or production communications.

## License

Unlicensed. All rights reserved pending a licensing decision.

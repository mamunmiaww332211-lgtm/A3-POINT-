# A3 POINT — Your Premium Shopping Destination

A full-stack, bilingual (English / Bengali) luxury e-commerce platform and independent Super Admin Dashboard built with React, TypeScript, Vite, Tailwind CSS, Express, and Firebase.

## Core Features
- **Customer Storefront**: Hero slider, dynamic category & subcategory filtering, search, discounted & trending collections, multi-image product detail pages with variants, wishlist, slide-over cart, bilingual EN/BN switching, order tracking, and profile management.
- **Super Admin Dashboard**: Real-time revenue/order analytics (Recharts), product & variant CRUD, category/subcategory management, order fulfillment & printable invoices, customer account controls, banner & advertisement scheduling with click/impression tracking, storefront branding/policies/payment settings, and versioned **Source Code ZIP Download & Release Management**.
- **Payment Architecture**: Cash on Delivery (COD), bKash, Nagad, and Online Payment Gateway with server-side verification, transaction records, refund tracking, and safe Demo Mode for development.
- **Security**: Firebase Authentication (Google + Email/Password), hardened `firestore.rules` with ESLint verification, server-side Firebase ID token verification, rate limiting, and zero-secret ZIP source packaging.

## Quick Start
```bash
npm install
cp .env.example .env
npm run dev
```
Open `http://localhost:3000`.

## Production Build
```bash
npm run lint
npm run build
npm start
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for complete Firebase, Cloud Functions, payment merchant, and multi-provider deployment instructions.

# Router dashboard visual system

Mode: Operate. Refine the existing compact ISP console; preserve its navigation, data, preferences and router behavior.

The reference theme uses white content and rows, a quiet gray canvas and table headers, a black resource header, and orange for actions and the current selection. Keep the system font and user-selected font size. Headings use the same text size as controls when appropriate, with moderate weight. Keep dense data rows; use space around toolbars and section boundaries instead.

Shared operator tokens in static/console.css: line #d8dce0, secondary text #535a63, focus #9a3e00, hover #fff4e8, selection #fff0df, table header #f1f3f5. Primary buttons use #ffb66e with #241303 text. Disabled configuration entries remain #c62828; enabled entries that lack dependencies remain gray. A busy button is a separate state from disabled configuration.

Keep auto-hiding navigation, centered column headings, left-aligned row values, sticky table headers, draggable columns and popup windows, and all table filtering and bulk actions. Management identity comes from the configured address. The skip link focuses the content without changing the page hash.

On phones, keep tables in their own horizontal scroll region and popups within the viewport. Long popup labels must wrap. Touch controls have larger targets without increasing desktop table row heights. Respect existing appearance choices; the reference-theme refinements do not replace the other nine themes.

No fonts, icon libraries, animation frameworks, polling, or new services are added. The menu icon is a small inline SVG. No backend/network behavior changes.

QA: build TypeScript and embedded dashboard; check desktop, tablet and a 390px touch viewport; inspect overview, firewall, Source NAT, navigation and edit popups; preserve disabled red, white rows, keyboard focus and cancellation. Preview data is synthetic and never applied to the router.

The mechanical design scan flagged legacy theme decorations and drag insertion indicators in existing CSS. This refinement does not rewrite those other themes or remove functional drag indicators.


## Overview and shared usability update

Overview prioritizes CPU cores and network activity, with server and memory details alongside. CPU meters show the same measured values as before using compact horizontal bars. All cores, all interface rows and existing BGP data remain available. Desktop summaries keep their single-line arrangement; phone headings and BGP toolbars wrap instead of overlapping. Resource graphs remain on Graphs, not Overview.

Every shared data table offers Width: Fit window (existing default) and Fit entries (content widths with horizontal scrolling). The browser remembers the choice separately for each table. Column visibility/order preferences, per-column filters, sorting, selection, row actions and rule ordering are retained. The column chooser has its own search; this search does not filter data rows or change visibility by itself.

Navigation search narrows available sections and clears on selection. The menu button closes reliably while the search input has focus. No shortcuts intercept browser controls. Searches and layout preferences stay in the browser; they add no server polling, dependencies or background services.

QA includes data-width persistence across refresh, column-picker search, sidebar search and focus/cancel behavior, no overlapping phone heading/BGP toolbar, all sixteen fixture cores at phone and desktop sizes, and compact meter compatibility across all ten appearance choices. Synthetic preview figures are never sent to the router.


## Landing Page Design adaptation

Audience: ISP operators managing this existing router. The main task is to understand traffic and service health, then open the relevant setting or graph. This is an authenticated work surface; marketing sections, testimonials, pricing, SEO claims and scroll-reveal effects do not apply. The skill's minimal high-intent layout is adapted as a traffic-first main column and a supporting server-health column.

Preserve the user's pinned system font, selected font size, compact rows, light surfaces, black/orange identity, auto-hidden navigation and all existing controls. These explicit preferences override the skill's stock-font and display-type defaults. Named text styles use the 12/16, 14/20 and 20/28 scale. Spacing follows 4/8/12/16/24/32. Surface corners are 4px; popups/login use 8px. Colors are flat; no decorative motion, fonts or libraries are added.

Overview now places the existing live Network section before CPU details, beside Server/NUMA/Processes. It keeps every existing row, CPU meter, source measurement and graph link. The graph link is the primary local drilldown action. The desktop header uses a single quieter CPU strip, retains all cores and makes the brand legible with a small authored SVG mark. Navigation sections are grouped Network/Traffic/System while preserving all destination routes, active-state logic and search. Sign-in is a compact branded form with the existing password authentication, inline error and loading states. Robots noindex/nofollow reinforces that this is an internal control panel.

Table sizing, column visibility/order/search, bulk actions, rules, draggable/resizable windows and Apply/Keep behavior stay unchanged. No backend, network, daemon, performance-tuning or polling changes are included.

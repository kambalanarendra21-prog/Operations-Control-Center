"""Unique, realistic website copy for the Tab 8 local (non-AI) site engine.

The old engine had 10 fixed content scripts, so in a batch of 20 domains every second site had
word-for-word the same copy. This module composes each domain's copy from per-niche banks
(offerings, process steps, audiences, outcomes, stats) and varied sentence patterns, using a
random generator seeded by the domain name: the same domain always gets the same site, and two
domains almost never share a headline, service list, FAQ or section heading.

compose_seed() returns the same dict shape the site builder already uses for niche seeds
(headline, lead, stats, services, steps, about_*, faqs, ...), plus headings / CTA labels.
Text may contain the {brand} and {email} placeholders; the builder fills them in.
"""
from __future__ import annotations

import hashlib
import random

# Each niche: label, bucket (design family), archetype (website type), client nouns, a project noun,
# 6+ offerings (name, description, 3 bullets), 6+ process steps, audiences, outcomes, stats.
# Stats are (value pattern, label, (low, high)); "{n}" in the value is replaced by a number in range.
NICHES: dict[str, dict] = {
    "architecture_urban_design": {
        "label": "Architecture & Spatial Design", "bucket": "portfolio", "archetype": "portfolio",
        "clients": "clients", "project": "commission",
        "offerings": [
            ("Concept & Massing Studies", "Site analysis, daylight modelling and massing options that settle the big decisions early.", ["Solar and wind studies", "Three massing options", "Zoning envelope check"]),
            ("Residential Architecture", "Private homes designed around how the family actually lives, from first sketch to keys.", ["Room-by-room briefing", "Material sample boards", "Planning submission"]),
            ("Adaptive Reuse", "Old warehouses, schools and shopfronts given a second life without losing their character.", ["Structural survey", "Heritage consent support", "Phased fit-out plan"]),
            ("Facade & Material Detailing", "Timber, brick and glass assemblies specified for longevity and low upkeep.", ["Thermal bridge review", "Weathering samples", "Detail drawing set"]),
            ("Landscape & Public Realm", "Courtyards, plazas and streetscapes that people want to spend time in.", ["Planting strategy", "Drainage design", "Lighting plan"]),
            ("Construction Administration", "Site visits, contractor queries and snagging handled until handover.", ["Fortnightly site reports", "Shop drawing review", "Final snag list"]),
        ],
        "steps": [("Site Visit", "We walk the plot, measure, photograph and listen."), ("Brief & Budget", "Needs, wish-list and cost ceiling agreed in writing."), ("Concept Design", "Two or three directions sketched and modelled."), ("Planning", "Drawings prepared and submitted to the local authority."), ("Technical Design", "Structure, services and details resolved for tender."), ("On Site", "Regular inspections through to completion.")],
        "audiences": ["homeowners", "developers", "schools and colleges", "community groups", "retail landlords"],
        "outcomes": ["buildings that age well", "lower running costs", "planning approval first time", "spaces full of daylight"],
        "stats": [("{n}", "Projects Completed", (24, 180)), ("{n}%", "First-Time Planning Approvals", (82, 97)), ("{n} yrs", "In Practice", (6, 31)), ("{n}", "Design Awards", (3, 19))],
    },
    "technology_saas": {
        "label": "Software & Cloud Platforms", "bucket": "saas", "archetype": "saas",
        "clients": "teams", "project": "rollout",
        "offerings": [
            ("Workflow Automation", "Replace spreadsheets and email chains with tracked, automated workflows.", ["Drag-and-drop builder", "Approval routing", "Audit history"]),
            ("Real-Time Analytics", "Live dashboards that pull from the tools your team already uses.", ["120+ connectors", "Scheduled reports", "Row-level permissions"]),
            ("Cloud Infrastructure Monitoring", "Know about slow services and failing jobs before customers do.", ["Uptime checks", "Alert routing", "Incident timeline"]),
            ("API Platform", "Well-documented REST and webhook APIs for building your own integrations.", ["Sandbox keys", "Versioned endpoints", "Usage metering"]),
            ("Team Collaboration Hub", "Projects, files and decisions in one place instead of five apps.", ["Shared workspaces", "Comment threads", "Granular sharing"]),
            ("Security & Compliance Suite", "Single sign-on, access reviews and evidence collection for audits.", ["SAML / OIDC SSO", "Access reviews", "Exportable audit logs"]),
        ],
        "steps": [("Discovery Call", "We map your current tools and the problem worth solving."), ("Pilot Workspace", "A sandbox loaded with your sample data."), ("Integration", "Connect identity, data sources and notifications."), ("Team Training", "Short live sessions plus recorded guides."), ("Go Live", "Phased switch-over with a rollback plan."), ("Quarterly Review", "Usage, adoption and roadmap check-ins.")],
        "audiences": ["operations teams", "product teams", "finance departments", "IT administrators", "growing startups"],
        "outcomes": ["fewer manual hand-offs", "faster month-end close", "one source of truth", "fewer late-night incidents"],
        "stats": [("{n}%", "Uptime Last 12 Months", (99, 99)), ("{n}k+", "Active Users", (4, 90)), ("{n} min", "Median Support Response", (4, 28)), ("{n}+", "Integrations", (40, 260))],
    },
    "healthcare": {
        "label": "Healthcare & Clinical Services", "bucket": "business", "archetype": "healthcare",
        "clients": "patients", "project": "care plan",
        "offerings": [
            ("General Consultations", "Unhurried appointments with a doctor who reads your history first.", ["Same-week appointments", "Video or in-person", "Follow-up notes by email"]),
            ("Preventive Health Checks", "Screenings matched to your age, family history and lifestyle.", ["Blood panels", "Cardiac screening", "Personal report"]),
            ("Chronic Condition Management", "Ongoing support for diabetes, blood pressure and asthma.", ["Care plan reviews", "Medication checks", "Nurse check-ins"]),
            ("Diagnostics & Imaging", "Lab tests and scans coordinated so results come back to one place.", ["On-site sample collection", "Ultrasound referrals", "Results walkthrough"]),
            ("Physiotherapy & Rehab", "Recovery programmes after surgery, injury or long illness.", ["Movement assessment", "Home exercise plan", "Progress tracking"]),
            ("Women's & Family Health", "Care for every stage, from prenatal visits to children's vaccines.", ["Prenatal reviews", "Child immunisations", "Family health records"]),
        ],
        "steps": [("Book", "Choose a time online or call the front desk."), ("Intake", "Share history and current medicines securely."), ("Consultation", "Examination, discussion and options explained plainly."), ("Tests if Needed", "Arranged on-site or with trusted partners."), ("Care Plan", "A written plan you can take home."), ("Follow-Up", "We check in to make sure it is working.")],
        "audiences": ["families", "working professionals", "older adults", "new parents", "athletes"],
        "outcomes": ["shorter waiting times", "clear explanations", "continuity with one care team", "earlier diagnosis"],
        "stats": [("{n}+", "Patients Seen Each Year", (1800, 14000)), ("{n}", "Specialists on the Team", (6, 38)), ("{n} hrs", "Typical Results Turnaround", (24, 72)), ("{n}/5", "Patient Rating", (4, 4))],
    },
    "supply_chain_logistics": {
        "label": "Logistics & Supply Chain", "bucket": "business", "archetype": "corporate",
        "clients": "shippers", "project": "shipment",
        "offerings": [
            ("Freight Forwarding", "Sea, air and road freight booked, tracked and documented end to end.", ["FCL and LCL sea freight", "Express air cargo", "Door-to-door options"]),
            ("Customs Brokerage", "Import and export paperwork filed correctly the first time.", ["Tariff classification", "Duty calculation", "Licence checks"]),
            ("Warehousing & Fulfilment", "Bonded and general storage with pick, pack and dispatch.", ["Barcode inventory", "Same-day dispatch", "Returns handling"]),
            ("Cold-Chain Transport", "Temperature-controlled moves for food, pharma and chemicals.", ["Live temperature logs", "Reefer fleet", "Excursion alerts"]),
            ("Last-Mile Delivery", "Scheduled and on-demand deliveries with proof of delivery.", ["Delivery windows", "Photo proof", "Customer SMS updates"]),
            ("Supply Chain Consulting", "Network design and carrier strategy to cut cost per unit.", ["Lane analysis", "Carrier tenders", "Inventory positioning"]),
        ],
        "steps": [("Quote", "Rates confirmed within one working day."), ("Booking", "Space reserved and pickup scheduled."), ("Documentation", "Invoices, packing lists and customs forms prepared."), ("In Transit", "Live tracking and proactive delay alerts."), ("Clearance", "Duties paid and goods released."), ("Delivery", "Signed proof of delivery and final invoice.")],
        "audiences": ["importers", "e-commerce brands", "manufacturers", "food distributors", "pharmaceutical firms"],
        "outcomes": ["fewer customs holds", "predictable transit times", "lower landed cost", "full shipment visibility"],
        "stats": [("{n}+", "Shipments Moved Monthly", (300, 9000)), ("{n}%", "On-Time Delivery", (94, 99)), ("{n}", "Countries Served", (18, 120)), ("{n}k sq ft", "Warehouse Space", (20, 400))],
    },
    "legal_services": {
        "label": "Legal Services", "bucket": "business", "archetype": "legal",
        "clients": "clients", "project": "matter",
        "offerings": [
            ("Business & Contract Law", "Contracts drafted and reviewed so you know exactly what you are signing.", ["Supplier agreements", "Shareholder agreements", "Terms of business"]),
            ("Employment Law", "Advice for employers and employees on hiring, disputes and exits.", ["Employment contracts", "Disciplinary advice", "Settlement agreements"]),
            ("Property & Conveyancing", "Residential and commercial purchases, sales and leases.", ["Title checks", "Lease negotiation", "Completion management"]),
            ("Family Law", "Divorce, separation and child arrangements handled with care.", ["Mediation support", "Financial settlements", "Child arrangements"]),
            ("Dispute Resolution", "Negotiation first, litigation when it is genuinely needed.", ["Letters before action", "Mediation", "Court representation"]),
            ("Wills & Estates", "Wills, powers of attorney and probate without the jargon.", ["Will drafting", "Lasting power of attorney", "Estate administration"]),
        ],
        "steps": [("Initial Call", "A short free call to understand the issue."), ("Engagement Letter", "Scope, fees and timeline agreed in writing."), ("Document Review", "We read everything and flag the risks."), ("Advice", "Clear options with likely outcomes and costs."), ("Action", "Drafting, negotiation or filing on your behalf."), ("Close-Out", "Final documents and next steps summarised.")],
        "audiences": ["small businesses", "start-up founders", "property buyers", "families", "employers"],
        "outcomes": ["fixed, transparent fees", "plain-English advice", "disputes settled early", "contracts that protect you"],
        "stats": [("{n}+", "Matters Handled", (400, 6000)), ("{n} yrs", "Average Partner Experience", (12, 28)), ("{n}%", "Cases Settled Before Trial", (71, 92)), ("{n}", "Practice Areas", (5, 14))],
    },
    "finance": {
        "label": "Financial Advisory & Wealth", "bucket": "business", "archetype": "financial",
        "clients": "clients", "project": "plan",
        "offerings": [
            ("Financial Planning", "A long-term plan covering savings, debt, property and retirement.", ["Cash-flow forecast", "Goal mapping", "Annual review"]),
            ("Investment Management", "Diversified portfolios managed to your risk level and timeline.", ["Risk profiling", "Quarterly rebalancing", "Clear fee breakdown"]),
            ("Retirement Planning", "Know when you can stop working and what income to expect.", ["Pension consolidation", "Drawdown modelling", "Tax-efficient withdrawals"]),
            ("Business Lending Advice", "The right loan or credit line, compared across lenders.", ["Lender comparison", "Application support", "Covenant review"]),
            ("Tax-Efficient Savings", "Allowances and wrappers used properly every year.", ["Allowance tracking", "Gift planning", "Year-end check"]),
            ("Protection & Insurance", "Life, income and critical illness cover sized correctly.", ["Needs analysis", "Policy comparison", "Claims support"]),
        ],
        "steps": [("Discovery Meeting", "Your goals, income, assets and worries."), ("Fact Find", "Statements and policies gathered securely."), ("Analysis", "We model scenarios and test the numbers."), ("Recommendation", "A written plan with costs in pounds and percent."), ("Implementation", "Accounts opened and transfers handled."), ("Ongoing Review", "Check-ins when life or markets change.")],
        "audiences": ["young families", "business owners", "people nearing retirement", "high earners", "first-time investors"],
        "outcomes": ["a clear retirement date", "lower tax bills", "fees you understand", "confidence about money"],
        "stats": [("${n}M+", "Assets Under Advice", (40, 900)), ("{n}", "Client Households", (120, 2400)), ("{n}%", "Client Retention", (91, 98)), ("{n} yrs", "Average Client Relationship", (6, 15))],
    },
    "food_restaurant": {
        "label": "Restaurant & Dining", "bucket": "restaurant", "archetype": "restaurant",
        "clients": "guests", "project": "booking",
        "offerings": [
            ("Seasonal Dinner Menu", "A short menu that changes with what local farms are harvesting.", ["Weekly specials", "Vegetarian tasting option", "Natural wine pairings"]),
            ("Weekend Brunch", "Slow mornings with fresh bakes, eggs your way and good coffee.", ["House sourdough", "Speciality coffee", "Kids' menu"]),
            ("Private Dining", "A private room for birthdays, team dinners and celebrations.", ["Up to 24 guests", "Set or sharing menus", "Personalised menu cards"]),
            ("Catering", "Our kitchen at your office, wedding or event.", ["Buffet or plated", "Staff and equipment", "Dietary labelling"]),
            ("Takeaway & Delivery", "Favourites packed to travel well and arrive hot.", ["Order online", "Plastic-free packaging", "Collection slots"]),
            ("Cooking Classes", "Hands-on evenings with our chefs, finishing with dinner.", ["Small groups", "Recipes to take home", "Gift vouchers"]),
        ],
        "steps": [("Reserve", "Book online or call for larger tables."), ("Arrive", "A drink while your table is set."), ("Order", "Staff talk you through the day's specials."), ("Dine", "Courses paced the way you like."), ("Dessert", "House-made sweets and digestifs."), ("Come Back", "Seasonal menus mean something new each visit.")],
        "audiences": ["couples", "families", "office teams", "food lovers", "event planners"],
        "outcomes": ["honest seasonal food", "warm, unhurried service", "a table that feels like home", "menus for every diet"],
        "stats": [("{n}", "Covers on a Busy Night", (60, 240)), ("{n}", "Local Suppliers", (8, 32)), ("{n}/5", "Guest Rating", (4, 4)), ("{n} yrs", "Serving the Neighbourhood", (3, 26))],
    },
    "ecommerce_retail": {
        "label": "Online Retail", "bucket": "ecommerce", "archetype": "ecommerce",
        "clients": "customers", "project": "order",
        "offerings": [
            ("Everyday Essentials", "Well-made basics that hold up to daily use.", ["Free returns", "Bundle savings", "Restock alerts"]),
            ("New Arrivals", "Fresh products added every week, in limited runs.", ["Early access list", "Size guides", "Customer photos"]),
            ("Gift Sets", "Ready-to-give boxes for birthdays, holidays and thank-yous.", ["Gift wrapping", "Personal notes", "Ship to recipient"]),
            ("Subscriptions", "Your regular items delivered on a schedule you control.", ["Skip or pause anytime", "Subscriber pricing", "Flexible dates"]),
            ("Bulk & Wholesale", "Trade pricing for shops, offices and events.", ["Volume discounts", "Net-30 invoicing", "Dedicated contact"]),
            ("Care & Repairs", "Keep what you bought working for years.", ["Repair service", "Spare parts", "Care guides"]),
        ],
        "steps": [("Browse", "Filter by size, colour, price and rating."), ("Checkout", "Card, wallet or pay later options."), ("Packed", "Orders packed within one working day."), ("Shipped", "Tracking link sent by email."), ("Delivered", "Usually two to four working days."), ("Support", "Easy returns and real people to talk to.")],
        "audiences": ["shoppers", "gift buyers", "small shops", "offices", "subscribers"],
        "outcomes": ["fast, tracked delivery", "products that last", "hassle-free returns", "fair prices"],
        "stats": [("{n}k+", "Orders Shipped", (8, 240)), ("{n}/5", "Average Review", (4, 4)), ("{n} days", "Free Returns Window", (30, 60)), ("{n}", "Products in Stock", (120, 2400))],
    },
    "education": {
        "label": "Education & Training", "bucket": "business", "archetype": "educational",
        "clients": "learners", "project": "course",
        "offerings": [
            ("Live Online Classes", "Small, interactive classes with a real teacher, not just videos.", ["Max 12 students", "Recorded sessions", "Weekly homework"]),
            ("Exam Preparation", "Structured revision and practice papers for key exams.", ["Diagnostic test", "Timed mock exams", "Marked feedback"]),
            ("One-to-One Tutoring", "Personal sessions that focus on exactly where you are stuck.", ["Flexible scheduling", "Progress reports", "Parent updates"]),
            ("Professional Certificates", "Career-focused programmes recognised by employers.", ["Industry projects", "Certificate on completion", "Career coaching"]),
            ("Corporate Training", "Courses tailored to your team's skills gaps.", ["Skills assessment", "On-site or remote", "Completion tracking"]),
            ("Summer Programmes", "Short intensive courses during the school holidays.", ["Project-based learning", "Small cohorts", "Showcase day"]),
        ],
        "steps": [("Free Assessment", "Find the right level and goal."), ("Course Match", "We recommend a class or tutor."), ("Enrol", "Pick a schedule and pay monthly or upfront."), ("Learn", "Live sessions plus practice between classes."), ("Track Progress", "Regular reports and teacher feedback."), ("Certify", "Exams, certificates and next steps.")],
        "audiences": ["students", "parents", "career changers", "working professionals", "HR teams"],
        "outcomes": ["better grades", "job-ready skills", "confidence in exams", "measurable progress"],
        "stats": [("{n}+", "Students Taught", (800, 24000)), ("{n}%", "Pass Rate", (88, 98)), ("{n}", "Qualified Tutors", (12, 140)), ("{n}", "Courses Available", (14, 90))],
    },
    "clean_energy_systems": {
        "label": "Solar & Clean Energy", "bucket": "saas", "archetype": "technology",
        "clients": "property owners", "project": "installation",
        "offerings": [
            ("Rooftop Solar Installation", "Panels designed for your roof, shading and energy use.", ["Free site survey", "Tier-1 panels", "25-year performance warranty"]),
            ("Battery Storage", "Store daytime solar for evenings and power cuts.", ["Backup power", "Smart charging", "App monitoring"]),
            ("EV Charging Points", "Home and workplace chargers installed and certified.", ["7 kW and 22 kW units", "Load management", "Grant applications"]),
            ("Commercial Energy Audits", "Find where your building wastes energy and money.", ["Meter data analysis", "Thermal imaging", "Payback report"]),
            ("Heat Pumps", "Efficient heating and hot water that replaces gas boilers.", ["Heat-loss survey", "Sized system design", "Annual servicing"]),
            ("Maintenance & Monitoring", "Keep systems producing at full output for decades.", ["Remote monitoring", "Panel cleaning", "Inverter checks"]),
        ],
        "steps": [("Survey", "Roof, meter and usage checked on site."), ("Design", "System sized and savings modelled."), ("Quote", "Fixed price with financing options."), ("Permits", "Grid and planning paperwork handled."), ("Install", "Most homes done in one or two days."), ("Monitor", "Live output in an app from day one.")],
        "audiences": ["homeowners", "farms", "schools", "warehouses", "property managers"],
        "outcomes": ["lower energy bills", "independence from price rises", "a smaller carbon footprint", "power during outages"],
        "stats": [("{n}+", "Systems Installed", (150, 4200)), ("{n} MW", "Capacity Installed", (2, 85)), ("{n}%", "Average Bill Reduction", (38, 74)), ("{n} yrs", "Panel Warranty", (25, 25))],
    },
    "real_estate": {
        "label": "Real Estate & Property", "bucket": "business", "archetype": "real_estate",
        "clients": "buyers and sellers", "project": "sale",
        "offerings": [
            ("Residential Sales", "Homes marketed with professional photos, floor plans and honest pricing.", ["Free valuation", "Professional photography", "Accompanied viewings"]),
            ("Lettings & Rentals", "Tenants found and referenced, rent collected on time.", ["Tenant referencing", "Deposit protection", "Inventory reports"]),
            ("Property Management", "Day-to-day care of your rental so you do not get the 3 a.m. calls.", ["24/7 repairs line", "Regular inspections", "Monthly statements"]),
            ("Commercial Property", "Offices, shops and industrial units sold and let.", ["Market appraisal", "Lease negotiation", "Investor introductions"]),
            ("New Developments", "Off-plan sales and marketing for developers.", ["Launch campaigns", "Show home staffing", "Reservation management"]),
            ("Buying Agent Service", "We find, assess and negotiate the right home for you.", ["Off-market access", "Survey coordination", "Price negotiation"]),
        ],
        "steps": [("Valuation", "A realistic price backed by local sales data."), ("Preparation", "Staging advice, photos and floor plan."), ("Listing", "Live on major portals and our buyer list."), ("Viewings", "Accompanied viewings with feedback."), ("Offers", "Negotiated and checked for proof of funds."), ("Completion", "We chase solicitors until keys change hands.")],
        "audiences": ["first-time buyers", "landlords", "families moving up", "investors", "developers"],
        "outcomes": ["the right price, not the highest promise", "faster sales", "reliable tenants", "fewer surprises"],
        "stats": [("{n}+", "Homes Sold", (120, 3200)), ("{n} days", "Average Time to Offer", (14, 45)), ("{n}%", "Of Asking Price Achieved", (96, 101)), ("{n}", "Properties Managed", (60, 900))],
    },
    "marketing_agency": {
        "label": "Marketing & Creative Agency", "bucket": "business", "archetype": "agency",
        "clients": "brands", "project": "campaign",
        "offerings": [
            ("Brand Strategy & Identity", "Positioning, naming and visual identity built from customer research.", ["Customer interviews", "Logo and type system", "Brand guidelines"]),
            ("Search Engine Optimisation", "Technical fixes and content that move pages up the rankings.", ["Technical audit", "Keyword roadmap", "Monthly reporting"]),
            ("Paid Social & Search", "Ads managed daily against cost-per-acquisition targets.", ["Creative testing", "Audience building", "Budget pacing"]),
            ("Content Production", "Articles, video and photography made for each channel.", ["Editorial calendar", "In-house video team", "Copywriting"]),
            ("Website Design", "Fast, accessible sites designed to convert visitors.", ["UX wireframes", "CMS build", "Conversion tracking"]),
            ("Email & CRM", "Lifecycle emails that bring customers back.", ["Welcome series", "Segmentation", "A/B testing"]),
        ],
        "steps": [("Kick-Off", "Goals, audience and budget agreed."), ("Research", "Customers, competitors and data reviewed."), ("Strategy", "A plan with channels, messages and KPIs."), ("Create", "Assets designed, written and approved."), ("Launch", "Campaigns live with tracking in place."), ("Optimise", "Weekly tweaks and monthly reports.")],
        "audiences": ["consumer brands", "B2B companies", "start-ups", "local businesses", "non-profits"],
        "outcomes": ["more qualified leads", "a brand people remember", "lower cost per sale", "reporting you can act on"],
        "stats": [("{n}+", "Campaigns Launched", (80, 1400)), ("{n}%", "Average ROAS Uplift", (24, 140)), ("{n}", "Specialists In-House", (8, 60)), ("{n}", "Industry Awards", (2, 21))],
    },
    "travel_hospitality": {
        "label": "Travel & Hospitality", "bucket": "business", "archetype": "travel",
        "clients": "travellers", "project": "trip",
        "offerings": [
            ("Tailor-Made Holidays", "Itineraries built around your dates, budget and interests.", ["Personal travel designer", "Flexible changes", "24/7 trip support"]),
            ("Boutique Hotel Stays", "Hand-picked hotels we have stayed in ourselves.", ["Room upgrades when available", "Late check-out", "Local tips"]),
            ("Guided Small-Group Tours", "Expert local guides and groups of twelve or fewer.", ["Expert guides", "Small groups", "Most meals included"]),
            ("Corporate Travel", "Flights, hotels and policy compliance for business travellers.", ["Travel policy setup", "Duty-of-care tracking", "Consolidated invoicing"]),
            ("Honeymoons & Celebrations", "Special trips with special touches.", ["Surprise extras", "Private transfers", "Romantic dinners"]),
            ("Adventure Travel", "Treks, safaris and dives planned safely.", ["Certified operators", "Gear lists", "Travel insurance help"]),
        ],
        "steps": [("Enquire", "Tell us where, when and who."), ("Ideas", "Two or three trip outlines with prices."), ("Refine", "Swap hotels, add days, adjust budget."), ("Book", "Deposit secures everything."), ("Prepare", "Documents, visas and packing advice."), ("Travel", "Support on call throughout.")],
        "audiences": ["couples", "families", "solo travellers", "business travellers", "adventure seekers"],
        "outcomes": ["trips without planning stress", "hotels that match the photos", "fair prices", "help when plans change"],
        "stats": [("{n}+", "Trips Planned", (900, 18000)), ("{n}", "Destinations", (30, 120)), ("{n}/5", "Traveller Rating", (4, 4)), ("{n} yrs", "Arranging Travel", (5, 34))],
    },
    "fashion_lifestyle": {
        "label": "Fashion & Lifestyle", "bucket": "ecommerce", "archetype": "ecommerce",
        "clients": "customers", "project": "order",
        "offerings": [
            ("Womenswear", "Considered pieces in natural fabrics, cut to last.", ["Size-inclusive range", "Fit notes on every item", "Free alterations"]),
            ("Menswear", "Wardrobe staples with quiet, well-made details.", ["Organic cotton", "Tailored fits", "Repair service"]),
            ("Accessories", "Bags, belts and jewellery made in small batches.", ["Full-grain leather", "Recycled metals", "Gift boxes"]),
            ("Personal Styling", "One-to-one sessions in store or by video.", ["Style questionnaire", "Capsule wardrobe plan", "Shopping list"]),
            ("Made-to-Measure", "Garments cut to your exact measurements.", ["Fabric selection", "Two fittings", "Six-week turnaround"]),
            ("Seasonal Collections", "Limited drops each season, never restocked.", ["Early access", "Lookbooks", "Waitlists"]),
        ],
        "steps": [("Discover", "Browse the collection or book a stylist."), ("Choose", "Fit guides and fabric notes on every page."), ("Order", "Secure checkout, gift wrapping available."), ("Delivered", "Carbon-neutral shipping."), ("Fit Check", "Free exchanges on size."), ("Care", "Repairs keep pieces in your wardrobe.")],
        "audiences": ["style-conscious shoppers", "gift buyers", "professionals", "conscious consumers", "brides and grooms"],
        "outcomes": ["fewer, better clothes", "a perfect fit", "ethical production", "a wardrobe that works together"],
        "stats": [("{n}k+", "Happy Customers", (6, 140)), ("{n}%", "Natural or Recycled Fabrics", (70, 96)), ("{n}", "Partner Workshops", (4, 18)), ("{n}/5", "Fit Rating", (4, 4))],
    },
    "nonprofit": {
        "label": "Charity & Community", "bucket": "general", "archetype": "nonprofit",
        "clients": "communities", "project": "programme",
        "offerings": [
            ("Community Food Programme", "Weekly food parcels and hot meals for families who need them.", ["Referral-free access", "Fresh produce", "Volunteer drivers"]),
            ("Youth Mentoring", "Trained mentors supporting young people through school and beyond.", ["One-to-one mentoring", "Homework clubs", "Work experience"]),
            ("Education Grants", "Funding for books, laptops and course fees.", ["Simple application", "Quick decisions", "Follow-up support"]),
            ("Emergency Relief", "Rapid response when disaster or crisis hits.", ["Shelter kits", "Clean water", "Local partners"]),
            ("Volunteer Network", "Hundreds of volunteers matched to where they help most.", ["Flexible hours", "Training provided", "Skills matching"]),
            ("Advocacy & Research", "Evidence that helps change policy for good.", ["Published reports", "Policy briefings", "Public campaigns"]),
        ],
        "steps": [("Listen", "We start with what the community says it needs."), ("Plan", "Programmes designed with local partners."), ("Fund", "Donations and grants matched to the plan."), ("Deliver", "Volunteers and staff on the ground."), ("Measure", "We track outcomes, not just activity."), ("Report", "Open accounts and impact reports every year.")],
        "audiences": ["families", "young people", "older neighbours", "volunteers", "donors"],
        "outcomes": ["lasting local change", "every donation accounted for", "stronger communities", "dignity for those we support"],
        "stats": [("{n}k+", "People Supported", (2, 140)), ("{n}", "Active Volunteers", (60, 2400)), ("{n}p", "Of Every Pound Spent on Programmes", (82, 92)), ("{n} yrs", "Serving the Community", (4, 40))],
    },
    "personal_portfolio": {
        "label": "Independent Design Studio", "bucket": "portfolio", "archetype": "portfolio",
        "clients": "clients", "project": "project",
        "offerings": [
            ("Brand Identity Design", "Logos, colour and type systems for new and growing brands.", ["Discovery workshop", "Logo suite", "Usage guide"]),
            ("Web & Product Design", "Interfaces that are simple to use and pleasant to look at.", ["User flows", "Clickable prototypes", "Design systems"]),
            ("Illustration", "Editorial and commercial illustration with a distinct style.", ["Editorial spots", "Packaging art", "Icon sets"]),
            ("Art Direction", "Guiding shoots and campaigns so everything feels consistent.", ["Mood boards", "Shoot planning", "On-set direction"]),
            ("Print & Packaging", "Books, labels and boxes designed for production.", ["Print-ready files", "Dielines", "Press checks"]),
            ("Design Mentoring", "Portfolio reviews and coaching for junior designers.", ["Portfolio review", "Career advice", "Monthly sessions"]),
        ],
        "steps": [("Hello", "A quick call to see if we are a good fit."), ("Proposal", "Scope, timeline and fee in one page."), ("Research", "Your audience, competitors and goals."), ("Design", "Concepts, feedback and refinement."), ("Deliver", "Final files organised and documented."), ("Support", "Help with launch and future updates.")],
        "audiences": ["start-ups", "publishers", "agencies", "independent brands", "cultural organisations"],
        "outcomes": ["work that stands out", "a smooth collaboration", "files that are easy to use", "on-time delivery"],
        "stats": [("{n}+", "Projects Delivered", (40, 400)), ("{n} yrs", "Freelancing", (3, 18)), ("{n}", "Repeat Clients", (12, 80)), ("{n}", "Publications Featured", (2, 24))],
    },
    "accounting_tax": {
        "label": "Accounting & Tax", "bucket": "business", "archetype": "professional_services",
        "clients": "clients", "project": "engagement",
        "offerings": [
            ("Bookkeeping", "Your books kept up to date every month, not every year.", ["Bank reconciliation", "Receipt capture", "Monthly P&L"]),
            ("Year-End Accounts", "Statutory accounts prepared and filed on time.", ["Company filings", "Director meetings", "Tax computation"]),
            ("Personal Tax Returns", "Self-assessment done properly, with every allowance claimed.", ["Deadline reminders", "Expense review", "Payment planning"]),
            ("Payroll", "Staff paid correctly, with payslips and filings handled.", ["Pension auto-enrolment", "Payslips", "Real-time filings"]),
            ("VAT & Sales Tax", "Registrations, returns and advice on the right scheme.", ["Quarterly returns", "Scheme review", "Inspection support"]),
            ("Management Reporting & CFO Support", "Forecasts and KPIs that help you make decisions.", ["Cash-flow forecast", "Budget vs actual", "Board packs"]),
        ],
        "steps": [("Free Review", "We look at your current setup and deadlines."), ("Fixed Quote", "A monthly fee with no surprise extras."), ("Onboarding", "Software connected and previous accountant contacted."), ("Monthly Work", "Books, payroll and returns done on schedule."), ("Check-Ins", "Quarterly calls to review the numbers."), ("Year End", "Accounts filed and tax minimised legally.")],
        "audiences": ["sole traders", "limited companies", "landlords", "start-ups", "contractors"],
        "outcomes": ["no missed deadlines", "legally lower tax bills", "numbers you understand", "more time to run the business"],
        "stats": [("{n}+", "Businesses Supported", (90, 1800)), ("{n}%", "Filings Submitted Early", (92, 100)), ("{n}", "Qualified Accountants", (3, 40)), ("{n} yrs", "In Practice", (5, 40))],
    },
    "construction_contracting": {
        "label": "Construction & Contracting", "bucket": "business", "archetype": "corporate",
        "clients": "clients", "project": "build",
        "offerings": [
            ("New Builds", "Homes and commercial buildings built from foundations to finish.", ["Groundworks", "Structural frame", "Full fit-out"]),
            ("Extensions & Loft Conversions", "More space without moving house.", ["Design and build", "Building control sign-off", "Fixed-price contracts"]),
            ("Commercial Fit-Out", "Offices, shops and restaurants fitted out on tight timelines.", ["Out-of-hours working", "M&E coordination", "Handover packs"]),
            ("Renovation & Refurbishment", "Older buildings brought up to modern standards.", ["Damp and structural repairs", "Rewiring", "Insulation upgrades"]),
            ("Groundworks & Civils", "Foundations, drainage and site preparation.", ["Excavation", "Drainage", "Concrete works"]),
            ("Project Management", "One point of contact managing trades, budget and programme.", ["Weekly progress reports", "Cost tracking", "Health and safety"]),
        ],
        "steps": [("Site Visit", "Scope, access and constraints assessed."), ("Estimate", "Itemised, fixed-price quotation."), ("Programme", "Start date and milestones agreed."), ("Build", "Daily site management and tidy sites."), ("Inspections", "Building control and quality checks."), ("Handover", "Snag-free completion and warranties.")],
        "audiences": ["homeowners", "developers", "retailers", "schools", "facilities managers"],
        "outcomes": ["projects finished on time", "fixed prices", "clean, safe sites", "workmanship that lasts"],
        "stats": [("{n}+", "Projects Completed", (80, 1600)), ("{n}%", "Delivered On Schedule", (90, 98)), ("{n} yrs", "Building Locally", (8, 45)), ("{n} yr", "Workmanship Guarantee", (10, 10))],
    },
    "fitness_wellness": {
        "label": "Fitness & Wellness", "bucket": "business", "archetype": "static_business",
        "clients": "members", "project": "programme",
        "offerings": [
            ("Personal Training", "One-to-one coaching built around your goals and schedule.", ["Fitness assessment", "Custom programme", "Progress check-ins"]),
            ("Small-Group Classes", "Strength, HIIT and mobility classes capped at ten people.", ["Coach-led sessions", "All levels", "Online booking"]),
            ("Yoga & Pilates", "Classes for flexibility, posture and a calmer mind.", ["Beginner courses", "Reformer Pilates", "Mat and props provided"]),
            ("Nutrition Coaching", "Simple, sustainable eating habits, not crash diets.", ["Food diary review", "Meal ideas", "Weekly accountability"]),
            ("Sports Massage & Recovery", "Treatment to ease tight muscles and speed up recovery.", ["Deep tissue massage", "Stretch therapy", "Recovery plans"]),
            ("Corporate Wellness", "Fitness and wellbeing programmes for workplaces.", ["Lunchtime classes", "Wellbeing talks", "Team challenges"]),
        ],
        "steps": [("Free Trial", "Try a class or session on us."), ("Assessment", "Goals, history and baseline measured."), ("Plan", "A programme that fits your week."), ("Train", "Coached sessions with good technique."), ("Track", "Monthly progress reviews."), ("Adjust", "Programme updated as you get stronger.")],
        "audiences": ["beginners", "busy professionals", "older adults", "runners and athletes", "new parents"],
        "outcomes": ["real strength gains", "more energy", "fewer aches and pains", "habits that stick"],
        "stats": [("{n}+", "Active Members", (120, 2400)), ("{n}", "Classes Each Week", (18, 90)), ("{n}", "Qualified Coaches", (4, 30)), ("{n}/5", "Member Rating", (4, 4))],
    },
    "dental_care": {
        "label": "Dental Care", "bucket": "business", "archetype": "healthcare",
        "clients": "patients", "project": "treatment",
        "offerings": [
            ("Check-Ups & Hygiene", "Regular exams and cleaning to keep teeth and gums healthy.", ["Digital X-rays", "Scale and polish", "Oral cancer screening"]),
            ("Cosmetic Dentistry", "Whitening, bonding and veneers for a confident smile.", ["Smile design", "Professional whitening", "Composite bonding"]),
            ("Invisible Aligners", "Straighter teeth with clear, removable aligners.", ["3D scan", "Treatment preview", "Monthly reviews"]),
            ("Dental Implants", "Permanent replacements for missing teeth.", ["CT planning", "Titanium implants", "Natural-looking crowns"]),
            ("Children's Dentistry", "Gentle care that helps kids enjoy visiting the dentist.", ["Fissure sealants", "Fluoride varnish", "Friendly team"]),
            ("Emergency Appointments", "Same-day help for toothache, breaks and swelling.", ["Same-day slots", "Pain relief", "Out-of-hours line"]),
        ],
        "steps": [("Book", "Online or by phone, evenings available."), ("Consultation", "Exam, scans and a frank discussion."), ("Treatment Plan", "Options and fixed costs in writing."), ("Treatment", "Comfortable care with numbing and sedation options."), ("Aftercare", "Clear instructions and a follow-up call."), ("Recall", "Reminders for your next check-up.")],
        "audiences": ["families", "nervous patients", "professionals", "children", "older adults"],
        "outcomes": ["pain-free visits", "a smile you are proud of", "clear prices", "healthy teeth for life"],
        "stats": [("{n}+", "Registered Patients", (900, 9000)), ("{n}", "Dentists & Hygienists", (4, 22)), ("{n}/5", "Patient Rating", (4, 4)), ("{n} yrs", "Caring for Smiles", (5, 38))],
    },
    "home_services": {
        "label": "Home Services & Repairs", "bucket": "business", "archetype": "static_business",
        "clients": "homeowners", "project": "job",
        "offerings": [
            ("Plumbing", "Leaks, blockages, boilers and bathroom installs.", ["Emergency call-outs", "Boiler servicing", "Bathroom fitting"]),
            ("Electrical", "Safe, certified electrical work for homes and small businesses.", ["Rewiring", "Fuse board upgrades", "Safety certificates"]),
            ("Heating & Air Conditioning", "Install, service and repair of heating and cooling systems.", ["Annual servicing", "Smart thermostats", "AC installation"]),
            ("Roofing & Gutters", "Repairs and replacements that keep the weather out.", ["Leak repairs", "Gutter cleaning", "Flat roofs"]),
            ("Handyman Services", "The small jobs list, finally done.", ["Flat-pack assembly", "Shelving and mounting", "Door and lock repairs"]),
            ("Painting & Decorating", "Interior and exterior painting with tidy prep.", ["Furniture protected", "Quality paints", "Clean finish"]),
        ],
        "steps": [("Call or Book", "Describe the job and pick a slot."), ("Quote", "A fixed price before work starts."), ("Arrive On Time", "A two-hour arrival window, with a text when we are close."), ("Do the Job", "Work done neatly by vetted, insured staff."), ("Tidy Up", "We leave the place as we found it."), ("Guarantee", "Workmanship guaranteed for twelve months.")],
        "audiences": ["homeowners", "landlords", "letting agents", "small offices", "property managers"],
        "outcomes": ["on-time arrivals", "fixed, fair prices", "jobs done right first time", "no mess left behind"],
        "stats": [("{n}+", "Jobs Completed", (900, 24000)), ("{n} hrs", "Typical Emergency Response", (1, 4)), ("{n}/5", "Customer Rating", (4, 4)), ("{n}", "Vetted Engineers", (6, 60))],
    },
    "manufacturing_engineering": {
        "label": "Manufacturing & Engineering", "bucket": "business", "archetype": "corporate",
        "clients": "OEMs", "project": "production run",
        "offerings": [
            ("CNC Machining", "Precision milling and turning in metals and plastics.", ["5-axis machining", "Tight tolerances", "Prototype to production"]),
            ("Sheet Metal Fabrication", "Laser cutting, bending and welding to drawing.", ["Laser cutting", "Press brake forming", "Powder coating"]),
            ("Product Engineering", "Design for manufacture that reduces cost and defects.", ["DFM reviews", "CAD modelling", "Tolerance analysis"]),
            ("Assembly & Testing", "Sub-assemblies and finished units built and tested.", ["Kitting", "Functional testing", "Serialised tracking"]),
            ("Quality Inspection", "Measurement and documentation your customers trust.", ["CMM inspection", "First-article reports", "ISO 9001 processes"]),
            ("Supply Chain Management", "Materials sourced and stocked so lines never stop.", ["Kanban stock", "Vendor management", "Call-off orders"]),
        ],
        "steps": [("RFQ", "Send drawings and quantities."), ("Quote", "Price and lead time within 48 hours."), ("DFM Review", "Suggestions to cut cost before cutting metal."), ("First Article", "Sample parts inspected and approved."), ("Production", "Scheduled runs with live status."), ("Delivery", "Packed, labelled and certified.")],
        "audiences": ["OEMs", "start-up hardware teams", "automotive suppliers", "medical device makers", "energy companies"],
        "outcomes": ["parts right first time", "shorter lead times", "lower unit cost", "full traceability"],
        "stats": [("{n}", "Machines on the Shop Floor", (12, 140)), ("{n}%", "First-Pass Yield", (96, 99)), ("{n} days", "Typical Lead Time", (5, 21)), ("ISO {n}", "Certified Quality", (9001, 9001))],
    },
    "hr_recruitment": {
        "label": "Recruitment & HR", "bucket": "business", "archetype": "professional_services",
        "clients": "employers", "project": "hire",
        "offerings": [
            ("Permanent Recruitment", "Shortlists of screened candidates within two weeks.", ["Role scoping", "Interview scheduling", "Offer negotiation"]),
            ("Contract & Temporary Staff", "Skilled people ready to start at short notice.", ["Pre-vetted talent pool", "Compliance checks", "Weekly timesheets"]),
            ("Executive Search", "Discreet searches for senior and board-level roles.", ["Market mapping", "Confidential approach", "Referencing"]),
            ("HR Outsourcing", "Policies, contracts and HR advice without a full-time team.", ["Employee handbook", "HR helpline", "Absence management"]),
            ("Employer Branding", "Make your company the one candidates want to join.", ["Careers page copy", "Job ad writing", "Candidate experience review"]),
            ("Onboarding Programmes", "New starters productive from week one.", ["Onboarding plans", "Buddy schemes", "30-60-90 reviews"]),
        ],
        "steps": [("Brief", "The role, team and must-haves agreed."), ("Search", "Database, network and targeted outreach."), ("Screen", "Interviews and skills checks by us."), ("Shortlist", "Three to five strong candidates presented."), ("Interview", "We schedule and gather feedback."), ("Offer & Start", "Negotiation and onboarding support.")],
        "audiences": ["growing companies", "hiring managers", "HR directors", "job seekers", "start-ups"],
        "outcomes": ["faster hiring", "people who stay", "lower agency spend", "a better candidate experience"],
        "stats": [("{n}+", "Placements Made", (300, 7000)), ("{n} days", "Average Time to Shortlist", (6, 14)), ("{n}%", "Still in Post After a Year", (86, 96)), ("{n}k", "Candidates in Network", (8, 160))],
    },
    "cybersecurity": {
        "label": "Cybersecurity", "bucket": "saas", "archetype": "technology",
        "clients": "organisations", "project": "assessment",
        "offerings": [
            ("Penetration Testing", "Certified testers find weaknesses before attackers do.", ["Web and API testing", "Internal networks", "Retest included"]),
            ("Managed Detection & Response", "Round-the-clock monitoring with analysts who act.", ["24/7 SOC", "Threat hunting", "Incident containment"]),
            ("Cloud Security Review", "Misconfigurations in AWS, Azure and Google Cloud found and fixed.", ["Configuration audit", "Identity review", "Remediation plan"]),
            ("Security Awareness Training", "Short, engaging training that reduces phishing clicks.", ["Phishing simulations", "Micro-lessons", "Department reporting"]),
            ("Compliance Readiness", "Get ready for ISO 27001, SOC 2 or Cyber Essentials.", ["Gap analysis", "Policy templates", "Audit support"]),
            ("Incident Response Retainer", "Experts on call when something goes wrong.", ["One-hour response", "Forensic investigation", "Recovery guidance"]),
        ],
        "steps": [("Scoping Call", "Systems, risks and priorities discussed."), ("Assessment", "Testing or review against agreed scope."), ("Findings", "Issues ranked by real-world risk."), ("Fix", "Clear remediation steps for your team."), ("Retest", "We confirm the fixes worked."), ("Monitor", "Continuous protection and reporting.")],
        "audiences": ["SaaS companies", "financial services", "healthcare providers", "law firms", "public sector bodies"],
        "outcomes": ["fewer breaches", "audits passed", "faster incident response", "staff who spot phishing"],
        "stats": [("{n}+", "Assessments Delivered", (200, 3400)), ("{n} min", "Average Alert Triage", (6, 18)), ("{n}", "Certified Testers", (6, 60)), ("{n}%", "Drop in Phishing Clicks", (48, 82))],
    },
    "interior_design": {
        "label": "Interior Design", "bucket": "portfolio", "archetype": "portfolio",
        "clients": "clients", "project": "room",
        "offerings": [
            ("Full Home Design", "Every room planned, sourced and installed for you.", ["Space planning", "Lighting design", "Full installation"]),
            ("Single-Room Makeovers", "Living rooms, kitchens and bedrooms transformed.", ["Mood board", "Furniture plan", "Shopping list"]),
            ("Kitchen & Bath Design", "Practical, beautiful kitchens and bathrooms.", ["Layout drawings", "Material selection", "Contractor liaison"]),
            ("Commercial Interiors", "Offices, cafés and boutiques designed for brand and comfort.", ["Brand-led concepts", "Acoustic planning", "Fit-out management"]),
            ("Furniture Sourcing", "Trade access to pieces you will not find on the high street.", ["Trade pricing", "Bespoke upholstery", "Delivery management"]),
            ("Styling for Sale", "Homes staged to photograph well and sell faster.", ["Furniture hire", "Accessory styling", "Photo-day prep"]),
        ],
        "steps": [("Consultation", "We visit, measure and talk through ideas."), ("Concept", "Mood boards, palettes and layouts."), ("Design", "Detailed drawings and specifications."), ("Sourcing", "Furniture, fabrics and fixtures ordered."), ("Installation", "Trades coordinated and everything placed."), ("Reveal", "The finished space, styled and ready.")],
        "audiences": ["homeowners", "boutique hotels", "restaurants", "developers", "offices"],
        "outcomes": ["rooms that feel like you", "smart use of space", "a calm, managed process", "finishes that last"],
        "stats": [("{n}+", "Rooms Designed", (90, 1400)), ("{n} yrs", "Designing Interiors", (4, 25)), ("{n}", "Trade Suppliers", (40, 300)), ("{n}", "Features in Design Press", (2, 16))],
    },
    "photography_media": {
        "label": "Photography & Video", "bucket": "portfolio", "archetype": "portfolio",
        "clients": "clients", "project": "shoot",
        "offerings": [
            ("Wedding Photography", "Natural, unposed coverage of your whole day.", ["Full-day coverage", "Online gallery", "Printed album"]),
            ("Commercial & Product", "Clean, consistent images for websites and catalogues.", ["Studio and location", "White-background packshots", "Retouching"]),
            ("Corporate Headshots", "Professional portraits for teams, on site or in studio.", ["Mobile studio", "Same-day selection", "Consistent lighting"]),
            ("Brand Video", "Short films that explain what you do and why it matters.", ["Scriptwriting", "Filming and edit", "Social cut-downs"]),
            ("Event Coverage", "Conferences, launches and parties captured in full.", ["Photo and video", "Same-day highlights", "Speaker coverage"]),
            ("Drone & Aerial", "Licensed aerial photography and video.", ["Licensed pilots", "Property and construction", "4K footage"]),
        ],
        "steps": [("Enquiry", "Date, location and the look you want."), ("Planning", "Shot list and schedule agreed."), ("Shoot", "Relaxed, organised and on time."), ("Selection", "Proof gallery to pick favourites."), ("Editing", "Colour-graded and retouched."), ("Delivery", "High-res files and prints delivered.")],
        "audiences": ["couples", "brands", "agencies", "event organisers", "estate agents"],
        "outcomes": ["images that tell your story", "fast turnaround", "a relaxed shoot", "content for every channel"],
        "stats": [("{n}+", "Shoots Completed", (200, 3600)), ("{n} days", "Typical Delivery Time", (3, 21)), ("{n}/5", "Client Rating", (4, 4)), ("{n}", "Published Features", (3, 40))],
    },
    "agriculture_agritech": {
        "label": "Agriculture & Agritech", "bucket": "business", "archetype": "corporate",
        "clients": "growers", "project": "season",
        "offerings": [
            ("Precision Farming Advice", "Soil and yield data turned into field-by-field plans.", ["Soil sampling", "Variable-rate maps", "Yield analysis"]),
            ("Irrigation Systems", "Drip and pivot irrigation designed to save water.", ["System design", "Sensor scheduling", "Maintenance plans"]),
            ("Crop Nutrition", "Fertiliser programmes matched to soil and crop.", ["Tissue testing", "Custom blends", "Application timing"]),
            ("Farm Equipment Supply", "Machinery and parts with servicing support.", ["New and used machinery", "Parts counter", "Field servicing"]),
            ("Greenhouse Solutions", "Controlled-environment growing for higher, steadier yields.", ["Climate control", "Hydroponics", "LED lighting"]),
            ("Produce Marketing", "Routes to market for growers of every size.", ["Buyer network", "Grading and packing", "Contract farming"]),
        ],
        "steps": [("Farm Visit", "Fields, soils and goals reviewed."), ("Testing", "Soil and water samples analysed."), ("Plan", "A season plan with costs and expected yields."), ("Implement", "Inputs and equipment delivered and set up."), ("Monitor", "In-season checks and sensor data."), ("Harvest Review", "Results compared and next season planned.")],
        "audiences": ["family farms", "large growers", "co-operatives", "greenhouse operators", "food processors"],
        "outcomes": ["higher yields", "less water and fertiliser wasted", "better prices for produce", "data-driven decisions"],
        "stats": [("{n}k acres", "Advised Each Season", (4, 240)), ("{n}%", "Average Yield Improvement", (8, 26)), ("{n}%", "Water Saved", (18, 45)), ("{n}", "Growers Supported", (60, 2200))],
    },
    "event_management": {
        "label": "Events & Experiences", "bucket": "business", "archetype": "event",
        "clients": "hosts", "project": "event",
        "offerings": [
            ("Corporate Conferences", "Multi-day conferences with speakers, AV and delegate management.", ["Venue sourcing", "Registration platform", "Live streaming"]),
            ("Weddings", "Calm, beautifully run wedding days.", ["Full or partial planning", "Supplier management", "On-the-day coordination"]),
            ("Product Launches", "Launch events that get press and social attention.", ["Creative concept", "Press invitations", "Content capture"]),
            ("Team Retreats", "Off-sites that mix strategy, fun and good food.", ["Agenda design", "Activities", "Travel logistics"]),
            ("Private Parties", "Milestone birthdays and celebrations, fully handled.", ["Theming and décor", "Catering", "Entertainment"]),
            ("Virtual & Hybrid Events", "Online events that keep remote audiences engaged.", ["Studio production", "Interactive tools", "Attendee analytics"]),
        ],
        "steps": [("Brief", "Purpose, guests, date and budget."), ("Concept", "Theme, venue options and rough costs."), ("Plan", "Suppliers booked and timeline built."), ("Promote", "Invitations, registration and reminders."), ("Deliver", "Our team runs everything on the day."), ("Debrief", "Photos, feedback and final costs.")],
        "audiences": ["companies", "couples", "brands", "associations", "families"],
        "outcomes": ["events that run to time", "guests who talk about it afterwards", "stress-free planning", "budgets kept"],
        "stats": [("{n}+", "Events Delivered", (150, 3200)), ("{n}k+", "Guests Hosted", (8, 420)), ("{n}", "Trusted Suppliers", (40, 400)), ("{n}/5", "Client Rating", (4, 4))],
    },
    "insurance_brokerage": {
        "label": "Insurance Brokerage", "bucket": "business", "archetype": "financial",
        "clients": "policyholders", "project": "policy",
        "offerings": [
            ("Business Insurance", "Liability, property and interruption cover for companies.", ["Market comparison", "Risk review", "Mid-term changes"]),
            ("Home & Contents", "Cover that actually matches what your home is worth.", ["Rebuild valuation", "High-value items", "Accidental damage"]),
            ("Motor & Fleet", "Car, van and fleet policies at competitive rates.", ["Multi-vehicle discounts", "Telematics options", "Claims handling"]),
            ("Life & Income Protection", "Protect your family if the worst happens.", ["Needs analysis", "Trust arrangements", "Critical illness cover"]),
            ("Professional Indemnity", "Cover for advice-based businesses and consultants.", ["Contract review", "Run-off cover", "Cyber add-ons"]),
            ("Claims Advocacy", "We fight your corner when you need to claim.", ["Claims notification", "Loss adjuster liaison", "Settlement negotiation"]),
        ],
        "steps": [("Review", "Current cover and risks checked."), ("Market", "Quotes from a panel of insurers."), ("Recommend", "Side-by-side comparison in plain English."), ("Bind", "Policy arranged and documents issued."), ("Support", "Changes and questions handled all year."), ("Renew", "We re-market before renewal.")],
        "audiences": ["small businesses", "homeowners", "fleet operators", "consultants", "families"],
        "outcomes": ["the right cover at a fair price", "claims paid", "no gaps in protection", "one point of contact"],
        "stats": [("{n}", "Insurers on Our Panel", (20, 80)), ("{n}k+", "Policies Arranged", (2, 60)), ("{n}%", "Clients Who Renew", (88, 97)), ("{n} yrs", "Broking Experience", (8, 40))],
    },
    "automotive_services": {
        "label": "Automotive Services", "bucket": "business", "archetype": "static_business",
        "clients": "drivers", "project": "repair",
        "offerings": [
            ("Servicing & MOT", "Manufacturer-schedule servicing that keeps your warranty valid.", ["Interim and full services", "Inspection testing", "Service book stamped"]),
            ("Diagnostics", "Warning lights and odd noises traced to the real cause.", ["Dealer-level scanners", "Written report", "No fix, no fee on diagnosis"]),
            ("Tyres & Alignment", "Quality tyres fitted and wheels aligned.", ["Budget to premium brands", "Four-wheel alignment", "Puncture repairs"]),
            ("Brakes & Suspension", "Safety-critical repairs done right.", ["Pads and discs", "Shock absorbers", "Brake fluid change"]),
            ("EV & Hybrid Care", "Trained technicians for electric and hybrid vehicles.", ["Battery health checks", "High-voltage safety", "Software updates"]),
            ("Bodywork & Paint", "Dents, scratches and accident repairs.", ["Colour matching", "Smart repairs", "Insurance work"]),
        ],
        "steps": [("Book", "Online, by phone or just drop in."), ("Inspect", "Technicians check the car and report back."), ("Approve", "No work without your OK on the price."), ("Repair", "Genuine or quality-equivalent parts."), ("Test Drive", "Checked on the road before handover."), ("Collect", "Explained invoice and old parts shown.")],
        "audiences": ["commuters", "families", "fleet managers", "classic car owners", "EV drivers"],
        "outcomes": ["honest diagnoses", "no surprise bills", "safer cars", "quick turnarounds"],
        "stats": [("{n}+", "Cars Serviced Each Year", (800, 9000)), ("{n}", "Qualified Technicians", (3, 24)), ("{n} mo", "Parts & Labour Warranty", (12, 24)), ("{n}/5", "Customer Rating", (4, 4))],
    },
    "veterinary_pet_care": {
        "label": "Veterinary & Pet Care", "bucket": "business", "archetype": "healthcare",
        "clients": "pet owners", "project": "visit",
        "offerings": [
            ("Wellness Exams", "Nose-to-tail checks that catch problems early.", ["Annual health check", "Weight and diet advice", "Senior pet screening"]),
            ("Vaccinations & Parasite Control", "Protection plans tailored to your pet's lifestyle.", ["Core vaccines", "Flea and worm plans", "Reminder service"]),
            ("Surgery", "Routine and advanced procedures in our own theatre.", ["Neutering", "Soft-tissue surgery", "Pain management"]),
            ("Dental Care for Pets", "Scale, polish and extractions under safe anaesthesia.", ["Dental X-rays", "Cleaning", "Home-care advice"]),
            ("Grooming & Boarding", "Clean, calm care while you are away.", ["Breed-specific grooming", "Daily updates", "Spacious kennels"]),
            ("Emergency Care", "Urgent help when your pet is unwell.", ["Same-day emergencies", "Overnight monitoring", "Partner hospital referrals"]),
        ],
        "steps": [("Book", "Online, by phone, or walk in for emergencies."), ("Welcome", "A quiet waiting area for cats and dogs."), ("Examination", "A thorough, gentle check-up."), ("Plan", "Treatment options and costs explained."), ("Treatment", "Care by experienced vets and nurses."), ("Follow-Up", "A call to see how your pet is recovering.")],
        "audiences": ["dog owners", "cat owners", "families with small pets", "breeders", "older pets' owners"],
        "outcomes": ["healthier, happier pets", "calmer visits", "costs explained upfront", "care you can trust"],
        "stats": [("{n}+", "Pets Registered", (900, 12000)), ("{n}", "Vets & Nurses", (4, 30)), ("{n}/5", "Owner Rating", (4, 4)), ("{n} yrs", "Caring for Local Pets", (4, 40))],
    },
    "consulting_strategy": {
        "label": "Management Consulting", "bucket": "business", "archetype": "consulting",
        "clients": "leadership teams", "project": "engagement",
        "offerings": [
            ("Growth Strategy", "Where to play and how to win, backed by market data.", ["Market sizing", "Competitor analysis", "Strategic options"]),
            ("Operational Improvement", "Leaner processes that cut cost and lead time.", ["Process mapping", "Lean workshops", "KPI dashboards"]),
            ("Digital Transformation", "Technology choices tied to real business outcomes.", ["Systems review", "Vendor selection", "Change roadmap"]),
            ("Mergers & Integration", "Due diligence and integration planning that protects value.", ["Commercial due diligence", "Synergy tracking", "Day-one planning"]),
            ("Organisation Design", "Structures, roles and decision rights that make sense.", ["Org diagnostics", "Role design", "Change communications"]),
            ("Interim Leadership", "Experienced executives to lead through transition.", ["Interim COO / CFO", "Turnaround support", "Board advisory"]),
        ],
        "steps": [("Diagnostic", "Interviews and data to find the real issue."), ("Hypothesis", "Early ideas tested with your team."), ("Analysis", "Evidence gathered and options compared."), ("Recommendation", "A clear plan with owners and dates."), ("Implementation", "We work alongside your people."), ("Results", "Benefits tracked against the baseline.")],
        "audiences": ["mid-sized companies", "private equity firms", "family businesses", "public bodies", "start-up founders"],
        "outcomes": ["measurable cost savings", "faster growth", "clear priorities", "changes that stick"],
        "stats": [("{n}+", "Engagements Delivered", (60, 900)), ("${n}M", "Client Savings Identified", (12, 480)), ("{n}%", "Clients Who Return", (68, 92)), ("{n}", "Senior Consultants", (6, 70))],
    },
}

# Website type -> niches that make sense when the domain name gives no industry hint.
TYPE_NICHES = {
    "technology": ["technology_saas", "cybersecurity", "clean_energy_systems"],
    "saas": ["technology_saas", "cybersecurity"],
    "startup": ["technology_saas", "cybersecurity", "clean_energy_systems", "agriculture_agritech"],
    "documentation": ["technology_saas", "cybersecurity"],
    "ecommerce": ["ecommerce_retail", "fashion_lifestyle"],
    "marketplace": ["ecommerce_retail", "fashion_lifestyle"],
    "product_catalog": ["ecommerce_retail", "fashion_lifestyle", "manufacturing_engineering"],
    "portfolio": ["personal_portfolio", "architecture_urban_design", "interior_design", "photography_media"],
    "personal_brand": ["personal_portfolio", "photography_media", "consulting_strategy"],
    "healthcare": ["healthcare", "dental_care", "veterinary_pet_care", "fitness_wellness"],
    "legal": ["legal_services"],
    "financial": ["finance", "accounting_tax", "insurance_brokerage"],
    "restaurant": ["food_restaurant"],
    "hotel": ["travel_hospitality"],
    "travel": ["travel_hospitality"],
    "educational": ["education"], "school": ["education"], "college": ["education"], "online_course": ["education"],
    "real_estate": ["real_estate", "construction_contracting", "interior_design"],
    "agency": ["marketing_agency", "personal_portfolio", "photography_media"],
    "consulting": ["consulting_strategy", "hr_recruitment", "accounting_tax"],
    "professional_services": ["accounting_tax", "legal_services", "hr_recruitment", "consulting_strategy", "insurance_brokerage"],
    "nonprofit": ["nonprofit"], "community": ["nonprofit"],
    "event": ["event_management"], "entertainment": ["event_management", "photography_media"],
    "job_portal": ["hr_recruitment"],
    # Static / dynamic / corporate business sites: everyday local and B2B businesses.
    "static_business": ["home_services", "automotive_services", "dental_care", "fitness_wellness", "accounting_tax",
                        "construction_contracting", "veterinary_pet_care", "insurance_brokerage", "interior_design",
                        "legal_services", "real_estate", "photography_media", "food_restaurant", "healthcare",
                        "hr_recruitment", "event_management", "finance", "marketing_agency", "education", "travel_hospitality"],
    "dynamic_business": ["marketing_agency", "technology_saas", "hr_recruitment", "event_management", "travel_hospitality",
                         "ecommerce_retail", "education", "fitness_wellness", "real_estate", "cybersecurity"],
    "corporate": ["consulting_strategy", "manufacturing_engineering", "supply_chain_logistics", "construction_contracting",
                  "insurance_brokerage", "finance", "cybersecurity", "agriculture_agritech", "hr_recruitment", "legal_services"],
}

# Old industry keys (from the domain keyword map) that have a niche here under the same name.
ALIASES = {"technology": "technology_saas", "saas": "technology_saas", "legal": "legal_services",
           "financial": "finance", "restaurant": "food_restaurant", "travel": "travel_hospitality",
           "ecommerce": "ecommerce_retail", "portfolio": "personal_portfolio", "agency": "marketing_agency"}

_HEADLINES = [
    "{o1} & {o2} for {aud_cap}",
    "{out_cap}, Delivered by {brand}",
    "{brand}: {o1} Done Properly",
    "{label} for {aud_cap} Who Expect More",
    "Straightforward {o1_lc} for {aud}",
    "Where {aud} Go for {o1_lc}",
    "{o1}, {o2} and {o3}",
    "Better {label_lc}, Built Around {out}",
    "{brand} — {label} With {out_cap}",
    "Trusted {o1_lc} for {aud}",
    "The Simple Route to {out}",
    "Your Partner for {o1_lc} and {o2_lc}",
]
_LEADS = [
    "{brand} helps {aud} with {o1_lc}, {o2_lc} and {o3_lc} — with {out} as the goal of every {project}.",
    "From {o1_lc} to {o2_lc}, {brand} gives {aud} one dependable team and {out}.",
    "We work with {aud} and {aud2} who want {out} and {out2}, without the usual runaround.",
    "{brand} is a team of {label_lc} specialists focused on {out}. Most of our {clients} come to us through recommendations.",
    "Clear advice, fair prices and {out} — that is what {aud} get when they work with {brand}.",
    "Whether you need {o1_lc} or {o3_lc}, {brand} handles it end to end so you can focus on what matters.",
    "{yrs} years of {label_lc} experience, now focused on {aud} who value {out}.",
    "Practical {label_lc} for {aud}: {o1_lc}, {o2_lc} and honest guidance at every step.",
]
_ABOUT_H = [
    "About {brand}", "Who We Are", "Why {clients_cap} Choose {brand}", "The Team Behind {brand}",
    "Our Story", "What Makes {brand} Different", "A Little About Us", "Meet {brand}",
]
_ABOUT_P1 = [
    "{brand} started with a simple idea: {aud} deserve {out} without paying for layers of overhead. Today we look after {clients} across {area} with the same personal approach.",
    "We are {a_size} team of {label_lc} specialists. Every {project} is led by someone senior, so you always speak to the person doing the work.",
    "Our {clients} stay with us because we explain things plainly, keep our promises on timing and price, and care about {out}.",
    "Since opening, {brand} has completed {count} {project}s for {aud} and {aud2}. Most new work still comes from people we have helped before.",
    "{brand} combines {o1_lc} and {o2_lc} under one roof, which means fewer hand-offs, fewer mistakes and {out2}.",
]
_ABOUT_P2 = [
    "Have a question or {a_project} in mind? Write to {email} and a member of the team will reply within one working day.",
    "We would be glad to hear about what you need. Email {email} or use the form below — no obligation, no hard sell.",
    "New {clients} usually start with a short call. Send a note to {email} with a few details and a good time to talk.",
    "You can reach us directly at {email}. We answer every message ourselves, usually the same day.",
]
_FAQ_POOL = [
    ("How quickly can {brand} start?", "Most {project}s begin within {days} working days of our first conversation, and urgent work can often be scheduled sooner."),
    ("How much does a typical {project} cost?", "It depends on scope, but we always give a written price before any work starts — and we stick to it unless you change the brief."),
    ("Do you work with {aud}?", "Yes. {aud_cap} are among our most regular {clients}, along with {aud2}."),
    ("What does {o1_lc} include?", "{o1_desc} It typically covers {o1_b1_lc}, {o1_b2_lc} and {o1_b3_lc}."),
    ("Can I combine {o1_lc} and {o2_lc}?", "Absolutely — many {clients} do. Bundling them usually saves time and a little money too."),
    ("What happens after I get in touch?", "{step1}: {step1_desc_lc} Then we agree next steps together, with no obligation."),
    ("How do you keep me updated?", "You get a named contact, regular progress updates by email, and a direct line to {email} whenever you need it."),
    ("Is there a guarantee?", "We stand behind our work. If something is not right, tell us and we will put it right promptly."),
    ("Do you offer {o3_lc}?", "Yes — {o3_desc_lc}"),
]
_SVC_H = ["What We Do", "Services", "How {brand} Can Help", "Our {svc_label}", "Where We Help", "What We Offer", "Capabilities", "Ways We Work With {clients_cap}"]
_SVC_K = ["Services", "What we do", "Expertise", "Our work", "Specialisms"]
_PROC_H = ["How It Works", "Our Process", "From First Call to Finished {project_cap}", "The {brand} Way", "Working With Us", "What to Expect", "Step by Step"]
_PROC_K = ["Process", "Approach", "How we work", "Method", "Step by step"]
_ABOUT_K = ["About", "Who we are", "Our story", "The team", "Why us"]
_FAQ_H = ["Frequently Asked Questions", "Common Questions", "Questions We Hear Often", "Good to Know", "Before You Get in Touch"]
_FAQ_K = ["FAQ", "Questions", "Answers", "Help"]
_CTA1 = ["Book a Consultation", "Get a Quote", "Talk to {brand}", "Request a Proposal", "Schedule a Call", "Start {a_project_cap}", "Get in Touch", "Contact Us Today"]
# Buttons that suit shops, restaurants and charities better than "Book a Consultation".
_CTA1_BY_BUCKET = {
    "ecommerce": ["Shop Now", "Browse the Collection", "Shop New Arrivals", "Explore the Range"],
    "restaurant": ["Book a Table", "Reserve Now", "See the Menu", "Plan Your Visit"],
    "general": ["Donate Now", "Get Involved", "Volunteer With Us", "Support Our Work"],
}
_CTA2 = ["Our Services", "See What We Do", "How It Works", "About Us", "Learn More", "View Services"]
_NAV = [
    {"about": "About", "services": "Services", "process": "Process", "contact": "Contact"},
    {"about": "Who We Are", "services": "What We Do", "process": "How It Works", "contact": "Get in Touch"},
    {"about": "Our Story", "services": "Services", "process": "Approach", "contact": "Contact Us"},
    {"about": "About Us", "services": "Expertise", "process": "Our Process", "contact": "Enquire"},
    {"about": "Team", "services": "Solutions", "process": "Method", "contact": "Contact"},
]
_CONTACT_H = ["Get in Touch with {brand}", "Start a Conversation", "Tell Us About Your {project_cap}", "Contact {brand}", "Let's Talk", "Request a Callback"]
_CONTACT_BTN = ["Send Message", "Send Enquiry", "Request a Call Back", "Submit", "Get My Quote", "Send"]
_AREAS = ["the city and surrounding towns", "the region", "the county", "the wider metro area", "several states", "the local area"]
_SIZES = ["small", "close-knit", "growing", "experienced", "independent", "specialist"]


def _lc(s: str) -> str:
    """Lower-case a title for use mid-sentence, keeping acronyms (API, EV, HR) intact."""
    return " ".join(w if (w.isupper() and len(w) > 1) or any(c.isdigit() for c in w) else w.lower() for w in s.split())


_SMALL_WORDS = {"a", "an", "and", "as", "at", "but", "by", "for", "in", "of", "on", "or", "the", "to", "with", "who", "&"}


def _title(s: str) -> str:
    """Headline case: capitalise words except short joining words; keep acronyms and {placeholders}."""
    out = []
    for i, w in enumerate(s.split(" ")):
        if w.startswith("{") or (w.isupper() and len(w) > 1) or any(c.isdigit() for c in w):
            out.append(w)
        elif i and w.lower() in _SMALL_WORDS:
            out.append(w.lower())
        else:
            out.append("-".join(p[:1].upper() + p[1:] for p in w.split("-")))
    return " ".join(out)


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:] if s else s


def niche_keys() -> list[str]:
    return list(NICHES.keys())


def resolve_niche(industry_key: str) -> str | None:
    k = (industry_key or "").strip().lower()
    k = ALIASES.get(k, k)
    return k if k in NICHES else None


def pick_niche(domain: str, batch_idx: int = 0, website_type: str = "") -> str:
    """Niche for a domain whose name gives no industry hint.

    Within one batch the position (batch_idx) walks a fixed shuffled order, so the first N domains
    all get different niches; the order itself depends on the website type.
    """
    wt = (website_type or "").strip().lower()
    pool = [k for k in TYPE_NICHES.get(wt, []) if k in NICHES] or list(NICHES.keys())
    order = pool[:]
    random.Random(f"niche-order::{wt}").shuffle(order)
    return order[batch_idx % len(order)]


def compose_seed(domain: str, brand: str, niche_key: str, salt: str = "") -> dict:
    """Build a unique copy set (niche-seed shaped) for one domain."""
    nk = resolve_niche(niche_key) or "consulting_strategy"
    n = NICHES[nk]
    rng = random.Random(int(hashlib.sha256(f"{domain}::{nk}::{salt}".encode()).hexdigest()[:16], 16))

    offers = rng.sample(n["offerings"], 3)
    auds = rng.sample(n["audiences"], 2)
    outs = rng.sample(n["outcomes"], 2)
    steps = n["steps"][:]
    # Keep the natural order but vary which 4 of the 6 steps appear (first and last always kept).
    middle = sorted(rng.sample(range(1, len(steps) - 1), 2))
    chosen_steps = [steps[0]] + [steps[i] for i in middle] + [steps[-1]]
    stats = []
    for val, lbl, (lo, hi) in rng.sample(n["stats"], 4):
        num = rng.randint(lo, hi) if hi > lo else lo
        if "/5" in val:
            stats.append((f"{rng.choice(['4.7', '4.8', '4.9', '5.0'])}/5", lbl))
        elif "%" in val and lo == hi == 99:
            stats.append((f"99.{rng.choice(['90', '95', '97', '99'])}%", lbl))
        else:
            stats.append((val.replace("{n}", f"{num:,}" if num >= 10000 else str(num)), lbl))
    label = n["label"]
    v = {
        "brand": "{brand}", "email": "{email}",
        "o1": offers[0][0], "o2": offers[1][0], "o3": offers[2][0],
        "o1_lc": _lc(offers[0][0]), "o2_lc": _lc(offers[1][0]), "o3_lc": _lc(offers[2][0]),
        "o1_desc": offers[0][1], "o3_desc_lc": offers[2][1][:1].lower() + offers[2][1][1:],
        "o1_b1_lc": _lc(offers[0][2][0]), "o1_b2_lc": _lc(offers[0][2][1]), "o1_b3_lc": _lc(offers[0][2][2]),
        "aud": auds[0], "aud2": auds[1], "aud_cap": _cap(auds[0]),
        "out": outs[0], "out2": outs[1], "out_cap": _cap(outs[0]),
        "label": label, "label_lc": _lc(label), "label_short": label.split("&")[0].strip(),
        "clients": n["clients"], "clients_cap": _cap(n["clients"]),
        "project": n["project"], "project_cap": n["project"].title(),
        "yrs": rng.randint(5, 28), "days": rng.choice([2, 3, 5, 7, 10]), "count": rng.choice([120, 240, 380, 600, 900, 1500]),
        "area": rng.choice(_AREAS), "size": (size := rng.choice(_SIZES)),
        "a_size": ("an " if size[0] in "aeiou" else "a ") + size,
        "a_project": ("an " if n["project"][0] in "aeiou" else "a ") + n["project"],
        "a_project_cap": ("an " if n["project"][0] in "aeiou" else "a ") + n["project"].title(),
        "svc_label": label.split("&")[0].strip() if label.split("&")[0].strip().endswith("Services") else label.split("&")[0].strip() + " Services",
        "step1": chosen_steps[0][0], "step1_desc_lc": chosen_steps[0][1][:1].lower() + chosen_steps[0][1][1:],
    }

    def f(t: str) -> str:
        return t.format(**v)

    faqs = [(f(q), f(a)) for q, a in rng.sample(_FAQ_POOL, 3)]
    return {
        "industry": nk,
        "sector_label": label,
        "bucket": n["bucket"],
        "archetype": n["archetype"],
        "headline": _title(f(rng.choice(_HEADLINES))),
        "lead": f(rng.choice(_LEADS)),
        "stats": stats,
        "services": [(o[0], o[1], list(o[2])) for o in offers],
        "steps": chosen_steps,
        "about_h": _title(f(rng.choice(_ABOUT_H))),
        "about_p1": f(rng.choice(_ABOUT_P1)),
        "about_p2": f(rng.choice(_ABOUT_P2)),
        "faqs": faqs,
        # Wording that used to be the same on every site.
        "services_h": f(rng.choice(_SVC_H)), "services_k": rng.choice(_SVC_K),
        "process_h": f(rng.choice(_PROC_H)), "process_k": rng.choice(_PROC_K),
        "about_k": rng.choice(_ABOUT_K),
        "faq_h": rng.choice(_FAQ_H), "faq_k": rng.choice(_FAQ_K),
        "cta1": f(rng.choice(_CTA1_BY_BUCKET.get(n["bucket"], _CTA1))), "cta2": rng.choice(_CTA2),
        "nav": rng.choice(_NAV),
        "contact_h": f(rng.choice(_CONTACT_H)), "contact_btn": rng.choice(_CONTACT_BTN),
        "section_order": rng.choice([(0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)]),
        "composed": True,
    }

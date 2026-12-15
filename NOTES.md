\# FlagLens Development Notes



Project Start Date: 08-Dec-2026



\---



\## 08-Dec-2026



\### Module 0 - Sample Application ✅



Completed:



\- Created e-commerce demo application.

\- Added feature flag infrastructure.

\- Added realistic checkout workflow.

\- Added payment, order, inventory and discount modules.

\- Created intentional feature interaction failure.



Feature Flags:



\- NEW\_PAYMENT

\- NEW\_ORDER\_FLOW

\- DISCOUNT\_ENGINE

\- INVENTORY\_SYNC



Known Bug:



NEW\_PAYMENT + NEW\_ORDER\_FLOW



Expected Result:



RuntimeError: Payment token missing



Verification:



✅ NEW\_PAYMENT -> PASS



✅ NEW\_ORDER\_FLOW -> PASS



✅ DISCOUNT\_ENGINE -> PASS



✅ INVENTORY\_SYNC -> PASS



✅ DISCOUNT\_ENGINE + INVENTORY\_SYNC -> PASS



✅ NEW\_PAYMENT + NEW\_ORDER\_FLOW -> FAIL



\---



\### Module 1 - Feature Flag Discovery ✅



Technology Used:



\- Python AST



Goal:



Automatically discover feature flags from source code.



Completed:



\- Scans all Python files.

\- Detects feature flag usage.

\- Identifies file names.

\- Identifies function names.

\- Ignores comments.

\- Ignores ordinary string references.



Discovered Flags:



\- NEW\_PAYMENT

\- NEW\_ORDER\_FLOW

\- DISCOUNT\_ENGINE

\- INVENTORY\_SYNC



Output Example:



NEW\_PAYMENT

→ payment.py

→ charge()



NEW\_ORDER\_FLOW

→ orders.py

→ place\_order()



Verification:



✅ Discovery output correct.



✅ Comment references ignored.



✅ String references ignored.



\---



\### Module 2 - Dependency Analysis ✅



Technology Used:



\- NetworkX

\- Python AST



Goal:



Build dependency graph between:



\- Feature Flags

\- Functions

\- Files



Graph Node Types:



\- Flag

\- Function

\- File



Graph Relationship Types:



\- Flag → Function

\- Function → Function

\- Function → File



Important Relationships:



NEW\_PAYMENT

→ charge()



NEW\_ORDER\_FLOW

→ place\_order()



checkout()

→ charge()



checkout()

→ place\_order()



Shared Variables Detected:



\- payment\_token

\- total

\- discount

\- status

\- items



Important Shared Variable:



payment\_token



Reason:



place\_order() creates or modifies payment\_token.



charge() consumes payment\_token.



This dependency is related to the known failure scenario.



Artifacts Generated:



✅ data/graph.json



Verification:



✅ Graph generated successfully.



✅ Function calls detected.



✅ Shared variables detected.



✅ payment\_token identified correctly.



\---



\## Current Project Status



✅ Module 0 - Sample Application



✅ Module 1 - Feature Discovery



✅ Module 2 - Dependency Analysis



⬜ Module 3 - Risk Detection Engine



⬜ Module 4 - Test Generation Engine



⬜ Module 5 - Verification Engine



⬜ FastAPI Backend



⬜ Frontend Integration



⬜ Final Demonstration



\---



\## Next Task



Module 3 - Risk Detection Engine



Objectives:



\- Analyze flag pairs.

\- Assign risk scores.

\- Detect high-risk interactions.

\- Generate evidence.

\- Identify:



NEW\_PAYMENT + NEW\_ORDER\_FLOW



as the highest-risk combination.



Expected Output:



Risk Pair:

NEW\_PAYMENT + NEW\_ORDER\_FLOW



Risk Level:

HIGH



Evidence:



\- Shared Variable

\- Shared Call Path

\- Shared Dependency

\- Runtime Failure Path



\---



\## Repository



GitHub Repository:



FlagLens (Private)



Current State:



✅ Backed up to GitHub



Last Successful Milestone:



Module 2 Completed


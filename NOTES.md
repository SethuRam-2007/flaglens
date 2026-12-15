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

\---



\## 08-Dec-2026



\### Module 5 - Verification Engine ✅



Technology Used:



\- Python

\- pytest



Completed:



\- Executed generated tests

\- Captured PASS / FAIL

\- Captured exception details

\- Captured tracebacks

\- Generated verification results



Results:



PASS:

4



FAIL:

1



Verified Failure:



NEW\_PAYMENT + NEW\_ORDER\_FLOW



Exception:



RuntimeError



Message:



Payment token missing



Artifacts:



\- backend/app/verification/

\- backend/run\_tests.py

\- backend/test\_verification.py

\- data/test\_results.json



Status:



✅ Verification Engine Complete



\---



\### Module 6 - Explainability Engine ✅



Technology Used:



\- Python



Completed:



\- Generated human-readable explanations

\- Linked explanations with risk evidence

\- Linked explanations with verification results



Example Explanation:



NEW\_PAYMENT and NEW\_ORDER\_FLOW were classified as HIGH risk because they interact through the shared variable payment\_token.



When NEW\_ORDER\_FLOW is enabled, payment\_token initialization is omitted.



When NEW\_PAYMENT is enabled, payment\_token becomes mandatory.



Executing the generated test confirmed the prediction and produced RuntimeError: Payment token missing.



Artifacts:



\- backend/app/explainability/

\- backend/explain\_risks.py

\- backend/test\_explainability.py

\- data/explanations.json



Status:



✅ Explainability Engine Complete



\---



\### FastAPI Integration ✅



Completed:



API Endpoints:



\- GET /health

\- POST /analyze

\- GET /flags

\- GET /graph

\- GET /risks

\- POST /generate-tests

\- POST /run-tests

\- GET /results

\- GET /explanations



Status:



✅ Backend API Complete



\---



\### Backend Integration Testing ✅



Completed:



End-To-End Pipeline Validation



Pipeline:



Source Code

↓

Discovery

↓

Dependency Analysis

↓

Risk Detection

↓

Test Generation

↓

Verification

↓

Explanation



Results:



✅ Integration Tests Passed



✅ FastAPI Endpoints Verified



✅ End-To-End Workflow Verified



\---



\## Current Project Status



✅ Sample Application



✅ Module 1 - Feature Discovery



✅ Module 2 - Dependency Analysis



✅ Module 3 - Risk Detection



✅ Module 4 - Test Generation



✅ Module 5 - Verification



✅ Module 6 - Explainability



✅ FastAPI Backend



✅ Integration Tests



⬜ Frontend Integration



⬜ Project Report



⬜ Presentation



\---



\## FlagLens Backend Version



Version:



v1.0



Status:



✅ Backend Complete


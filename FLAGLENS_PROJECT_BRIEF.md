\# FlagLens



\## Project Overview



FlagLens is a software engineering tool that helps developers detect risky feature flag interactions before software is released.



Unlike traditional feature-flag management systems, FlagLens focuses on:



\- Discovering feature flags from source code

\- Building dependency relationships

\- Identifying potentially risky flag combinations

\- Generating targeted tests

\- Verifying risks through execution

\- Explaining detected risks



\---



\## Problem Statement



Modern applications use feature flags to release functionality safely.



Individual feature flags may work correctly when enabled alone.



However, when multiple feature flags are enabled together, unexpected interactions can occur and cause failures.



These issues are often difficult to detect before deployment.



FlagLens aims to identify these risky combinations early and recommend tests to verify them.



\---



\## Demo Application



The prototype includes a sample e-commerce application.



Feature Flags:



\- NEW\_PAYMENT

\- NEW\_ORDER\_FLOW

\- DISCOUNT\_ENGINE

\- INVENTORY\_SYNC



\### Expected Behaviour



Scenario 1



NEW\_PAYMENT enabled



Result:



PASS



\---



Scenario 2



NEW\_ORDER\_FLOW enabled



Result:



PASS



\---



Scenario 3



NEW\_PAYMENT + NEW\_ORDER\_FLOW enabled



Result:



FAIL



Reason:



RuntimeError: Payment token missing



\---



Scenario 4



DISCOUNT\_ENGINE + INVENTORY\_SYNC



Result:



PASS



\---



\## Core Workflow



Source Code



↓



Feature Flag Discovery



↓



Dependency Analysis



↓



Risk Detection



↓



Test Generation



↓



Test Execution



↓



Verification



↓



Risk Explanation



\---



\## Core Modules



\### Module 1



Feature Flag Discovery



Purpose:



Scan Python source code and identify feature flags.



Output:



\- Flag Name

\- File Name

\- Function Name



\---



\### Module 2



Dependency Analysis



Purpose:



Build relationships between:



\- Feature Flags

\- Functions

\- Modules



Output:



Dependency Graph



\---



\### Module 3



Risk Detection



Purpose:



Identify risky feature flag combinations.



Consider:



\- Shared Functions

\- Shared State

\- Shared Variables

\- Conditional Execution Paths

\- Exception Paths



Output:



Risk Score

Risk Level

Risk Evidence



\---



\### Module 4



Targeted Test Generation



Purpose:



Generate tests only for risky combinations.



Output:



Pytest test cases



\---



\### Module 5



Verification Engine



Purpose:



Execute generated tests.



Output:



\- PASS

\- FAIL

\- Exception

\- Traceback



\---



\### Module 6



Explainability Engine



Purpose:



Explain why a combination was considered risky.



Output:



Human-readable explanation with evidence.



\---



\## Technology Stack



\### Backend



\- Python

\- FastAPI

\- AST (Abstract Syntax Tree)

\- NetworkX

\- JSON file storage (`data/*.json` and per-upload isolated workspaces)

\- Pytest



\### Frontend



\- React

\- TypeScript

\- Tailwind CSS

\- React Flow



\---



\## Folder Structure Goal



backend/

frontend/

sample\_app/

generated\_tests/

data/



\---



\## APIs (Future)



GET /flags



GET /graph



GET /risks



POST /generate-tests



POST /run-tests



GET /results



\---



\## Research Goal



Determine whether static code analysis and dependency relationships can help predict risky feature flag interactions before deployment.



The system should reduce the number of feature-flag combinations developers need to test manually.



\---



\## Success Criteria



The prototype should successfully:



1\. Discover feature flags

2\. Build dependency relationships

3\. Detect risky interactions

4\. Generate tests

5\. Verify failures through execution

6\. Explain why a risk was detected



Expected Outcome:



FlagLens should correctly identify:



NEW\_PAYMENT + NEW\_ORDER\_FLOW



as a high-risk interaction and verify the failure using automated testing.


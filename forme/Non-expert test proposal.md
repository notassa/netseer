# Proposal: non-expert understanding test

Status: **draft, not approved.** Nobody may be recruited until the supervisor agrees and you know whether UniKL requires ethics approval.

## Question
Do people without security training understand an alert better with NetSeer than with the raw Suricata alert? This is the part of the aim that the lecturer's test cannot answer.

## People
- **8 people.** Minimum 4. Use 4 or 8, so that every group below has the same number of people.
- They use computers comfortably, and someone like them could run a small office network. No security job, and no security course beyond an introduction.
- Not people who helped build NetSeer or have seen it.

## Design
Everyone does both conditions, on different cases:
- **Raw:** the Suricata alert lines of the case.
- **NetSeer:** a printout of the case facts and its saved AI explanation with RAG.

Six cases from the 30 scoring cases, in three similar pairs. The numbers are those on the answer sheet.

| Pair | Set X | Set Y | Type |
|---|---|---|---|
| 1 | Case 3 | Case 17 | Low: unusual HTTP traffic |
| 2 | Case 2 | Case 15 | Medium: contact from a blocklisted address |
| 3 | Case 9 | Case 16 | Medium: possible scan of one service |

The pairs were chosen by title and band only. The lecturer should confirm that each pair is equally difficult. There is no High pair, because no two High cases looked similar enough.

| Group | First | Second |
|---|---|---|
| 1 | Set X, raw | Set Y, NetSeer |
| 2 | Set Y, raw | Set X, NetSeer |
| 3 | Set X, NetSeer | Set Y, raw |
| 4 | Set Y, NetSeer | Set X, raw |

Put people in groups at random. This stops practice, or one easier set, from favouring either condition.

## Session (planned for 45 minutes, to be checked in a pilot)
1. Explain the test and get signed consent.
2. Show one practice case that is not used in the test.
3. Six cases, at most 5 minutes each. No internet, no help. Record the time for each.
4. Ask which version they preferred, and why.
5. Tell them the correct answers, because some explanations may be wrong.

## Questions for each case
1. What happened?
2. How serious is it, and why?
3. What would you do first?
4. What can't you tell from this information?

## Scoring
- Each answer gets 0 (wrong or missing), 1 (partly right) or 2 (right). Maximum 8 per case.
- The key is the lecturer's `Answer sheet.md`, finished before the test.
- The scorer sees typed answers without the person's name or the condition. Not the owner, if possible.
- Also count unsafe or unnecessary actions, for example disconnecting the office for a harmless alert.

## Results to report
- Each person's average score with NetSeer minus their average with raw alerts. Show all the differences and the median.
- The same for time, plus the number of unsafe or unnecessary actions per condition.
- All results, including cases where NetSeer did worse.

**Decide before the test what counts as "improved".** Suggested: the median difference is above 0, at least 6 of 8 people score higher with NetSeer, and unsafe actions do not increase. This limit is a proposal, not taken from a paper.

## Limits to state in the report
- Eight people give early evidence, not proof for all non-expert users.
- It tests printed cases, not use of the app, and has no High case.
- It tests NetSeer as a whole. It cannot show whether RAG caused a difference.

## Privacy
Use codes (P1 to P8), not names. Keep consent forms apart from the answers. Never commit either to the repo. People may stop at any time without giving a reason.

## Before it can start
1. The supervisor agrees, and UniKL's ethics rule is known.
2. The lecturer finishes the answer sheet and confirms the pairs.
3. One pilot person tries it. Their result is not counted.
4. The printouts, consent form and question sheets are made.

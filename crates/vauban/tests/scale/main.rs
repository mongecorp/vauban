//! Re-evaluation's and a draft preview's budgets on a synthetic corpus at the scale the product
//! is sized for: run by `just budget-scale` alone, never by `ci` or `budget`.

mod corpus;
mod deadline;
mod matching;
mod preview;
mod reevaluation;
mod rejudging;

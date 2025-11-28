/**
 * @name Race Condition in Financial Transactions
 * @description Detects potential race conditions in financial operations that lack proper locking mechanisms
 * @kind problem
 * @problem.severity critical
 * @security-severity 9.0
 * @precision high
 * @id js/race-condition-financial
 * @tags security
 *       external/cwe/cwe-362
 *       business-logic
 *       race-condition
 *       financial
 */

import javascript

/**
 * Financial operations that need synchronization
 */
class FinancialOperation extends DataFlow::MethodCallNode {
  string operationType;
  
  FinancialOperation() {
    // Balance operations
    (this.getMethodName() in ["getBalance", "checkBalance", "fetchBalance"] and
     operationType = "balance-read") or
    (this.getMethodName() in ["updateBalance", "setBalance", "debit", "credit"] and
     operationType = "balance-write") or
    // Transfer operations
    (this.getMethodName() in ["transfer", "sendMoney", "withdraw", "deposit"] and
     operationType = "transfer") or
    // Payment operations
    (this.getMethodName() in ["processPayment", "chargeCard", "refund"] and
     operationType = "payment") or
    // Inventory operations
    (this.getMethodName() in ["checkStock", "getInventory", "checkAvailability"] and
     operationType = "inventory-read") or
    (this.getMethodName() in ["updateStock", "decrementInventory", "reserveItem"] and
     operationType = "inventory-write")
  }
  
  string getOperationType() { result = operationType }
  
  DataFlow::FunctionNode getEnclosingFunction() {
    result = this.getContainer()
  }
}

/**
 * Async operations without proper synchronization
 */
class UnsynchronizedAsyncOperation extends DataFlow::FunctionNode {
  UnsynchronizedAsyncOperation() {
    // Function is async or returns a promise
    (this.getFunction() instanceof AsyncFunction or
     exists(ReturnStmt ret |
       ret.getContainer() = this.getFunction() and
       ret.getExpr().(CallExpr).getCalleeName() = "Promise"
     )) and
    // Contains financial operations
    exists(FinancialOperation op |
      op.getEnclosingFunction() = this
    ) and
    // No locking mechanism detected
    not exists(LockingMechanism lock |
      lock.getContainer() = this
    )
  }
}

/**
 * Locking mechanisms
 */
class LockingMechanism extends DataFlow::CallNode {
  LockingMechanism() {
    // Mutex/semaphore libraries
    this.getCalleeName() in ["lock", "acquire", "mutex", "semaphore", "synchronized"] or
    // Redis locks
    this = DataFlow::moduleMember("redis", ["lock", "set"]).getACall() or
    // Database transactions
    this.getMethodName() in ["beginTransaction", "startTransaction", "transaction"] or
    // Atomic operations
    this.getMethodName() in ["findAndModify", "findOneAndUpdate", "increment", "decrement"]
  }
}

/**
 * Check-then-act patterns (TOCTOU)
 */
class CheckThenActPattern extends DataFlow::FunctionNode {
  FinancialOperation checkOp;
  FinancialOperation actOp;
  
  CheckThenActPattern() {
    exists(IfStmt ifStmt |
      ifStmt.getContainer() = this.getFunction() and
      // Check operation in condition
      checkOp.getEnclosingFunction() = this and
      checkOp.getOperationType().matches("%-read") and
      // Act operation in body
      actOp.getEnclosingFunction() = this and
      actOp.getOperationType().matches("%-write") and
      // Check happens before act
      checkOp.getAstNode().getLocation().getStartLine() < 
      actOp.getAstNode().getLocation().getStartLine()
    )
  }
  
  FinancialOperation getCheckOperation() { result = checkOp }
  FinancialOperation getActOperation() { result = actOp }
}

/**
 * Double-spending vulnerability pattern
 */
class DoubleSpendingPattern extends DataFlow::FunctionNode {
  DoubleSpendingPattern() {
    exists(FinancialOperation op1, FinancialOperation op2 |
      op1.getEnclosingFunction() = this and
      op2.getEnclosingFunction() = this and
      op1 != op2 and
      op1.getOperationType() = "balance-write" and
      op2.getOperationType() = "balance-write" and
      // Multiple balance updates without synchronization
      not exists(LockingMechanism lock |
        lock.getContainer() = this and
        lock.getAstNode().getLocation().getStartLine() < op1.getAstNode().getLocation().getStartLine()
      )
    )
  }
}

from DataFlow::Node issue, string message
where
  (issue instanceof UnsynchronizedAsyncOperation and
   message = "Async financial operation without proper synchronization - potential race condition") or
  (exists(CheckThenActPattern pattern |
     issue = pattern.getActOperation() and
     message = "Check-then-act pattern in financial operation - potential TOCTOU vulnerability")) or
  (issue instanceof DoubleSpendingPattern and
   message = "Multiple balance updates without locking - potential double-spending vulnerability")
select issue, message

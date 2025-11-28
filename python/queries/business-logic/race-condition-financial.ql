/**
 * @name Race Condition in Financial Operations (Python)
 * @description Detects race conditions in financial operations lacking proper synchronization
 * @kind problem
 * @problem.severity critical
 * @security-severity 9.0
 * @precision high
 * @id py/race-condition-financial
 * @tags security
 *       external/cwe/cwe-362
 *       business-logic
 *       race-condition
 */

import python

/**
 * Financial operations
 */
class FinancialOperation extends CallNode {
  string opType;
  
  FinancialOperation() {
    // Balance operations
    (this.getMethodName() in ["get_balance", "check_balance", "fetch_balance"] and
     opType = "balance-read") or
    (this.getMethodName() in ["update_balance", "set_balance", "debit", "credit"] and
     opType = "balance-write") or
    // Transfer operations  
    (this.getMethodName() in ["transfer", "send_money", "withdraw", "deposit"] and
     opType = "transfer") or
    // Payment operations
    (this.getMethodName() in ["process_payment", "charge_card", "refund"] and
     opType = "payment") or
    // Inventory operations
    (this.getMethodName() in ["check_stock", "get_inventory"] and
     opType = "inventory-read") or
    (this.getMethodName() in ["update_stock", "decrement_inventory"] and
     opType = "inventory-write")
  }
  
  string getOperationType() { result = opType }
}

/**
 * Async operations without locks
 */
class UnsynchronizedAsyncOperation extends Function {
  UnsynchronizedAsyncOperation() {
    // Async function
    exists(Name async |
      async = this.getADecorator() and
      async.getId() in ["async", "asyncio.coroutine"]
    ) and
    // Contains financial operations
    exists(FinancialOperation op |
      op.getScope() = this
    ) and
    // No locking detected
    not exists(LockingMechanism lock |
      lock.getScope() = this
    )
  }
}

/**
 * Locking mechanisms
 */
class LockingMechanism extends CallNode {
  LockingMechanism() {
    // Threading locks
    this.getMethodName() in ["acquire", "release", "lock", "unlock"] or
    // Database transactions
    this.getMethodName() in ["begin_transaction", "start_transaction", "atomic"] or
    // Django ORM locks
    this.getMethodName() in ["select_for_update", "get_or_create"] or
    // Redis locks
    exists(AttributeAccess attr |
      attr = this.getFunc() and
      attr.getObject().(Name).getId() = "redis" and
      attr.getName() in ["lock", "setnx"]
    )
  }
}

/**
 * Check-then-act patterns
 */
class CheckThenActPattern extends Function {
  FinancialOperation checkOp;
  FinancialOperation actOp;
  
  CheckThenActPattern() {
    exists(If ifStmt |
      ifStmt.getScope() = this and
      checkOp.getScope() = this and
      actOp.getScope() = this and
      checkOp.getOperationType().matches("%-read") and
      actOp.getOperationType().matches("%-write") and
      checkOp.getLocation().getStartLine() < actOp.getLocation().getStartLine()
    )
  }
}

/**
 * Django/SQLAlchemy unsafe patterns
 */
class UnsafeORMPattern extends MethodCallNode {
  UnsafeORMPattern() {
    // Multiple separate updates instead of atomic
    exists(MethodCallNode other |
      this.getMethodName() = "save" and
      other.getMethodName() = "save" and
      this != other and
      this.getScope() = other.getScope() and
      not exists(CallNode atomic |
        atomic.getFunc().(Name).getId() = "atomic" and
        atomic.getScope() = this.getScope()
      )
    ) or
    // Non-atomic increment/decrement
    (this.getMethodName() in ["update", "filter"] and
     not this.getMethodName() = "F")
  }
}

from AstNode issue, string message
where
  (issue instanceof UnsynchronizedAsyncOperation and
   message = "Async financial operation without proper locking - race condition risk") or
  (issue instanceof CheckThenActPattern and
   message = "Check-then-act pattern detected - potential TOCTOU vulnerability") or
  (issue instanceof UnsafeORMPattern and
   message = "Non-atomic database operations - potential race condition")
select issue, message

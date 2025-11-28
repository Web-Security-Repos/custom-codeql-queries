/**
 * @name Business Workflow Bypass
 * @description Detects potential bypasses of business workflow steps
 * @kind problem
 * @problem.severity error
 * @security-severity 8.0
 * @precision medium
 * @id js/workflow-bypass
 * @tags security
 *       external/cwe/cwe-840
 *       business-logic
 *       workflow
 */

import javascript

/**
 * Workflow step functions
 */
class WorkflowStep extends DataFlow::FunctionNode {
  int stepOrder;
  string stepName;
  
  WorkflowStep() {
    // Identified by naming pattern
    exists(string name |
      name = this.getName() and
      (
        (name.matches("step%") and 
         stepOrder = name.regexpCapture("step([0-9]+)", 1).toInt() and
         stepName = name) or
        (name.matches("%Step%") and
         stepName = name and
         stepOrder = 0) or
        (name in ["validateOrder", "checkPayment", "verifyAddress", "confirmOrder",
                 "processPayment", "shipOrder", "completeOrder"] and
         stepName = name and
         stepOrder = 0)
      )
    )
  }
  
  int getStepOrder() { result = stepOrder }
  string getStepName() { result = stepName }
  
  predicate hasStateCheck() {
    exists(IfStmt check |
      check.getContainer() = this.getFunction() and
      exists(PropAccess access |
        access = check.getCondition().getAChildExpr*() and
        access.getPropertyName().toLowerCase().matches(["%state%", "%status%", "%step%", "%phase%"])
      )
    )
  }
}

/**
 * Direct workflow step calls without validation
 */
class WorkflowBypass extends DataFlow::CallNode {
  WorkflowStep targetStep;
  
  WorkflowBypass() {
    targetStep.getACall() = this and
    // Called from route handler
    exists(DataFlow::FunctionNode handler |
      this.getContainer() = handler and
      exists(DataFlow::MethodCallNode route |
        route.getMethodName() in ["get", "post", "put", "delete"] and
        handler = route.getCallback(_)
      )
    ) and
    // Step doesn't check state
    not targetStep.hasStateCheck() and
    // Not the first step
    targetStep.getStepOrder() > 1
  }
  
  WorkflowStep getTargetStep() { result = targetStep }
}

/**
 * State machine violations
 */
class StateMachineViolation extends DataFlow::PropWrite {
  StateMachineViolation() {
    // Direct state assignment from user input
    this.getPropertyName().toLowerCase() in ["state", "status", "phase", "step"] and
    exists(DataFlow::PropRead read |
      read.getBase().asExpr().(VarAccess).getName() in ["req", "request"] and
      read.getPropertyName() in ["body", "query", "params"] and
      DataFlow::localFlow(read.getAPropertyRead(), this.getRhs())
    )
  }
}

/**
 * Missing sequential validation
 */
class MissingSequentialValidation extends DataFlow::FunctionNode {
  MissingSequentialValidation() {
    // Function updates order/transaction status
    exists(DataFlow::PropWrite write |
      write.getContainer() = this and
      write.getPropertyName() in ["status", "state", "orderStatus", "paymentStatus"] and
      write.getRhs().getStringValue() in ["completed", "paid", "shipped", "delivered"]
    ) and
    // Doesn't check previous status
    not exists(IfStmt check |
      check.getContainer() = this.getFunction() and
      exists(BinaryExpr comp |
        comp = check.getCondition() and
        comp.getAnOperand().(PropAccess).getPropertyName() in ["status", "state"]
      )
    )
  }
}

/**
 * Coupon/discount bypass patterns
 */
class CouponBypass extends DataFlow::Node {
  CouponBypass() {
    // Multiple coupon applications
    exists(DataFlow::PropWrite write1, DataFlow::PropWrite write2 |
      write1.getPropertyName().toLowerCase().matches("%discount%") and
      write2.getPropertyName().toLowerCase().matches("%discount%") and
      write1 != write2 and
      write1.getContainer() = write2.getContainer() and
      this = write2
    ) or
    // User-controlled discount percentage
    exists(DataFlow::PropWrite write |
      write.getPropertyName().toLowerCase().matches(["%discount%", "%coupon%"]) and
      exists(DataFlow::PropRead read |
        read.getBase().asExpr().(VarAccess).getName() = "req" and
        DataFlow::localFlow(read.getAPropertyRead(), write.getRhs())
      ) and
      this = write
    )
  }
}

from DataFlow::Node issue, string message
where
  (exists(WorkflowBypass bypass |
     issue = bypass and
     message = "Direct call to workflow step '" + bypass.getTargetStep().getStepName() + 
               "' without state validation - potential workflow bypass")) or
  (issue instanceof StateMachineViolation and
   message = "State/status can be directly set from user input - workflow bypass risk") or
  (issue instanceof MissingSequentialValidation and
   message = "Status update without checking previous state - potential sequence bypass") or
  (issue instanceof CouponBypass and
   message = "Coupon/discount manipulation vulnerability detected")
select issue, message

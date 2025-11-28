/**
 * @name Workflow Bypass in Python
 * @description Detects potential business workflow bypass vulnerabilities
 * @kind problem
 * @problem.severity error
 * @security-severity 8.0
 * @precision medium
 * @id py/workflow-bypass
 * @tags security
 *       business-logic
 *       workflow
 */

import python

/**
 * Workflow step functions
 */
class WorkflowStep extends Function {
  string stepName;
  
  WorkflowStep() {
    stepName = this.getName() and
    stepName.matches(["%step%", "%validate%", "%verify%", "%confirm%",
                      "%process%", "%complete%", "%finalize%"])
  }
  
  string getStepName() { result = stepName }
  
  predicate hasStateCheck() {
    exists(If ifStmt |
      ifStmt.getScope() = this and
      exists(AttributeAccess access |
        access = ifStmt.getTest().getAChildNode*() and
        access.getName() in ["state", "status", "phase", "step"]
      )
    )
  }
}

/**
 * State machine violations
 */
class StateMachineViolation extends Assignment {
  StateMachineViolation() {
    // Direct state assignment from user input
    exists(Name target |
      target = this.getTarget() and
      target.getId() in ["state", "status", "phase"]
    ) and
    exists(AttributeAccess source |
      source = this.getValue() and
      source.getObject().(AttributeAccess).getObject().(Name).getId() = "request"
    )
  }
}

/**
 * Missing sequential validation
 */
class MissingSequentialValidation extends Function {
  MissingSequentialValidation() {
    // Updates status without checking previous
    exists(Assignment assign |
      assign.getScope() = this and
      assign.getTarget().(Name).getId() in ["status", "state"] and
      assign.getValue().(StringLiteral).getValue() in ["completed", "paid", "shipped"]
    ) and
    not exists(If ifStmt |
      ifStmt.getScope() = this and
      exists(Compare comp |
        comp = ifStmt.getTest() and
        comp.getAnOperand().(Name).getId() in ["status", "state"]
      )
    )
  }
}

/**
 * Coupon bypass patterns
 */
class CouponBypass extends Function {
  CouponBypass() {
    // Multiple discount applications
    exists(Assignment a1, Assignment a2 |
      a1.getScope() = this and
      a2.getScope() = this and
      a1 != a2 and
      a1.getTarget().(Name).getId().matches("%discount%") and
      a2.getTarget().(Name).getId().matches("%discount%")
    ) or
    // User-controlled discount
    exists(Assignment assign |
      assign.getScope() = this and
      assign.getTarget().(Name).getId().matches("%discount%") and
      assign.getValue().(AttributeAccess).getObject().(Name).getId() = "request"
    )
  }
}

from AstNode issue, string message
where
  (exists(WorkflowStep step |
     not step.hasStateCheck() and
     issue = step and
     message = "Workflow step '" + step.getStepName() + "' lacks state validation")) or
  (issue instanceof StateMachineViolation and
   message = "State can be directly set from user input - workflow bypass risk") or
  (issue instanceof MissingSequentialValidation and
   message = "Status update without checking previous state") or
  (issue instanceof CouponBypass and
   message = "Coupon/discount manipulation vulnerability")
select issue, message

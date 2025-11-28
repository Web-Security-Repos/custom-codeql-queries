/**
 * @name Quantity and Inventory Manipulation
 * @description Detects vulnerabilities in quantity/inventory management logic
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id js/quantity-manipulation
 * @tags security
 *       business-logic
 *       inventory
 */

import javascript

/**
 * Quantity operations
 */
class QuantityOperation extends DataFlow::Node {
  string operation;
  
  QuantityOperation() {
    // Quantity assignments from user input
    exists(DataFlow::PropWrite write |
      write.getPropertyName().toLowerCase().matches(["%quantity%", "%qty%", "%amount%", 
                                                     "%count%", "%units%", "%stock%"]) and
      exists(DataFlow::PropRead read |
        read.getBase().asExpr().(VarAccess).getName() in ["req", "request"] and
        DataFlow::localFlow(read.getAPropertyRead(), write.getRhs())
      ) and
      this = write and
      operation = "user-quantity"
    ) or
    // Inventory checks
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() in ["checkStock", "getInventory", "checkAvailability"] and
      this = call and
      operation = "inventory-check"
    ) or
    // Inventory updates
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() in ["updateStock", "decrementInventory", "incrementStock"] and
      this = call and
      operation = "inventory-update"
    )
  }
  
  string getOperation() { result = operation }
}

/**
 * Integer overflow/underflow patterns
 */
class IntegerOverflowPattern extends BinaryExpr {
  IntegerOverflowPattern() {
    this.getOperator() in ["+", "-", "*"] and
    exists(DataFlow::Node operand |
      operand.asExpr() = this.getAnOperand() and
      exists(DataFlow::PropRead read |
        read.getBase().asExpr().(VarAccess).getName() = "req" and
        DataFlow::localFlow(read.getAPropertyRead(), operand)
      )
    ) and
    // No bounds checking
    not exists(IfStmt check |
      check.getCondition().(BinaryExpr).getAnOperand() = this
    )
  }
}

/**
 * Zero/negative quantity checks
 */
predicate hasQuantityValidation(DataFlow::Node qty) {
  exists(IfStmt check, BinaryExpr comp |
    comp = check.getCondition() and
    (
      // Check for negative
      (comp.getOperator() in ["<", "<="] and
       comp.getLeftOperand() = qty.asExpr() and
       comp.getRightOperand().(NumberLiteral).getValue() = "0") or
      // Check for positive
      (comp.getOperator() in [">", ">="] and
       comp.getLeftOperand() = qty.asExpr() and
       comp.getRightOperand().(NumberLiteral).getValue() = "0") or
      // Check for max limit
      (comp.getOperator() in ["<", "<="] and
       comp.getLeftOperand() = qty.asExpr() and
       exists(NumberLiteral limit |
         limit = comp.getRightOperand() and
         limit.getValue().toInt() > 0
       ))
    )
  )
}

/**
 * Cart manipulation patterns
 */
class CartManipulation extends DataFlow::FunctionNode {
  CartManipulation() {
    // Function that modifies cart
    this.getName().toLowerCase().matches(["%cart%", "%basket%", "%additem%", "%updatequantity%"]) and
    // Takes quantity from user input without validation
    exists(QuantityOperation qtyOp |
      qtyOp.getContainer() = this and
      qtyOp.getOperation() = "user-quantity" and
      not hasQuantityValidation(qtyOp)
    )
  }
}

/**
 * Fractional quantity for non-divisible items
 */
class FractionalQuantity extends DataFlow::CallNode {
  FractionalQuantity() {
    this.getCalleeName() = "parseFloat" and
    exists(DataFlow::Node arg |
      arg = this.getArgument(0) and
      arg.asExpr().(PropAccess).getPropertyName().toLowerCase().matches(["%quantity%", "%qty%"])
    ) and
    // Used in a context that suggests items (not measurements)
    exists(DataFlow::PropRead read |
      read.getBase().asExpr().(VarAccess).getName().toLowerCase().matches(["%product%", "%item%", 
                                                                           "%ticket%", "%seat%"])
    )
  }
}

/**
 * Unlimited quantity patterns
 */
class UnlimitedQuantity extends DataFlow::PropWrite {
  UnlimitedQuantity() {
    this.getPropertyName().toLowerCase().matches(["%quantity%", "%qty%"]) and
    not exists(IfStmt check |
      check.getContainer() = this.getContainer().asExpr() and
      exists(BinaryExpr comp |
        comp = check.getCondition() and
        comp.getAnOperand().(PropAccess).getPropertyName() = this.getPropertyName()
      )
    )
  }
}

from DataFlow::Node issue, string message
where
  (exists(QuantityOperation op |
     op.getOperation() = "user-quantity" and
     not hasQuantityValidation(op) and
     issue = op and
     message = "User-controlled quantity without validation - potential manipulation")) or
  (issue instanceof IntegerOverflowPattern and
   message = "Integer overflow/underflow possible in quantity calculation") or
  (issue instanceof CartManipulation and
   message = "Cart manipulation vulnerability - unvalidated quantity from user") or
  (issue instanceof FractionalQuantity and
   message = "Fractional quantities allowed for discrete items") or
  (issue instanceof UnlimitedQuantity and
   message = "No maximum limit check on quantity - potential abuse")
select issue, message

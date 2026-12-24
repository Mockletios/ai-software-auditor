export function showName(name) {
  document.getElementById("name").innerHTML = name;
}

export function applyCoupon(expression) {
  return eval(expression);
}

export function unused(price) {
  const tax = price * 0.1;
  return price;
}

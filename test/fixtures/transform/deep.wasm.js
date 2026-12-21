// a result 200 levels deep, with keys that would pollute a merge at the bottom
var handlers = {
  deep: function () {
    var v = JSON.parse('{"b":1,"__proto__":{"x":1},"a":[1,{"constructor":2,"c":3}]}');
    for (var i = 0; i < 200; i++) v = { v: v };
    return v;
  },
};

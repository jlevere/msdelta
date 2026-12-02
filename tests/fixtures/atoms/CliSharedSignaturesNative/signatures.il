.assembly extern mscorlib {}
.assembly extern Other {}
.assembly Signatures {}
.module Signatures.dll
// INSERT
.class public A extends [mscorlib]System.Object {}
.class public B extends [mscorlib]System.Object {}
.class public Probe extends [mscorlib]System.Object {
 .field public static class A SharedField
 .method public static class B Shared(class A x) cil managed {
  .locals init (class A, class B)
  ldnull
  ret
 }
 .method public static void Reverse() cil managed {
  .locals init (class B, class A)
  ret
 }
 .method public static void Primitive() cil managed {
  .locals init (int32, class A, class B)
  ret
 }
 .method public static void Vector() cil managed {
  .locals init (class A[], class B)
  ret
 }
 .method public static void* Pointer(class A x) cil managed {
  ldc.i4.0
  conv.u
  ret
 }
 .method public static void Uses() cil managed {
  ldnull
  call class B [Other]External::Shared(class A)
  pop
  ldsfld class A [Other]External::SharedField
  pop
  ret
 }
 .method public static int32 Control() cil managed {
  ldc.i4.0
  ret
 }
}

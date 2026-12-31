// Read a static field from a stopped HotSpot VM without executing guest code.
import sun.jvm.hotspot.HotSpotAgent;
import sun.jvm.hotspot.oops.*;
import sun.jvm.hotspot.utilities.SystemDictionaryHelper;

class StaticField {
    public static void main(String[] args) throws Exception {
        HotSpotAgent agent = new HotSpotAgent();
        agent.attach(args[0], args[1]);
        try {
            String expr = args[2];
            int dot = expr.lastIndexOf('.');
            InstanceKlass klass = SystemDictionaryHelper.findInstanceKlass(expr.substring(0, dot));
            if (klass != null) {
                for (Field field : klass.getStaticFields()) {
                    if (field.getID().getName().equals(expr.substring(dot + 1))) {
                        // Each primitive field type has its own getValue return type.
                        Object value = field.getClass().getMethod("getValue", Oop.class)
                            .invoke(field, klass.getJavaMirror());
                        System.out.println(value instanceof Oop oop ? oop.getHandle() : value);
                        return;
                    }
                }
            }
            throw new IllegalArgumentException("Missing static field " + expr);
        } finally {
            agent.detach();
        }
    }
}

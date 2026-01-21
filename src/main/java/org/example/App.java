package org.example;

public class App 
{
    public static void main( String[] args )
    {
        ByteArrayUtility utility = new ByteArrayUtilityImpl();
        utility.byteArrayToHex();
//        utility.hexToByteArray();
        utility.analyzeByteArray();
    }
}
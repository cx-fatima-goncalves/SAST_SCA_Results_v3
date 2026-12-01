using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Data.SqlClient;

namespace SQLi_1
{
    class Program
    {
        static void Main(string[] args)
        {
            try
            {
                var user = args[0];
                var pwd = Encrypt(args[1]);
                Login(user, pwd);
            }
            catch  
            {

                Console.WriteLine("An error has occurred !!");
            }
            
        }

        private static  string Encrypt(string plain)
        {
            return plain;
        }

        private static void Login(string username,string password)
        {
            try
            {
                using (var conn = new SqlConnection("conn..."))
                {
                    // Parameterized query: user input is bound as data, never parsed as SQL
                    var sql = "SELECT * FROM Users WHERE username = @username AND pwd = @password";
                    using (var cmd = new SqlCommand(sql))
                    {
                        cmd.Parameters.Add("@username", System.Data.SqlDbType.NVarChar, 256).Value = username;
                        cmd.Parameters.Add("@password", System.Data.SqlDbType.NVarChar, 256).Value = password;
                        cmd.Connection = conn;
                        cmd.ExecuteScalar();
                    }

                }
            }
            catch  
            {

                Console.WriteLine("An error has occurred !!");
            }
           
        }
    }
}

